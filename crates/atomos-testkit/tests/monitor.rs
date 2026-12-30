// SPDX-License-Identifier: Apache-2.0

//! What the hypervisor is asked over QMP, held to the commands QEMU's
//! protocol documents, against a QMP of the test's own on a socket: its
//! greeting, the negotiation, an event between a command and its answer, a
//! refusal, a screen dumped to a file, and a connection closed with no
//! answer. That QEMU does what it is asked is the acceptance tests' to say.
//!
//! The client is `atomos-qemu`'s and the screen and keys are the
//! harness's: one QMP of the test's own holds both, here, in the crate that
//! reaches both -- rather than written twice (§5d rule 30).

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use atomos_qemu::monitor;
use atomos_testkit::screen;

/// How long nothing more is heard before the commands heard so far are
/// all there are: the client waits for each answer, so its commands are
/// all in by then.
const QUIET: Duration = Duration::from_millis(200);

/// A QMP of the test's own: each command it hears, in order, and its socket
/// -- named through its directory's descriptor, which `_directory` holds open:
/// a socket's address holds 107 bytes, and the directory's path is as long
/// as the checkout is deep. The directory goes with it.
struct Fake {
    _directory: atomos_qemu::directory::Directory,
    _temporary: tempfile::TempDir,
    socket: PathBuf,
    heard: Receiver<String>,
}

impl Fake {
    /// Answering on a socket of `name`'s, for as long as the test runs.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn start(name: &str) -> Self {
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-qmp-{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let directory =
            atomos_qemu::directory::Directory::open(temporary.path()).expect("the directory");
        let socket = directory
            .address(&temporary.path().join("qmp.sock"))
            .expect("an address");
        let listener = UnixListener::bind(&socket).expect("bound");
        let (tell, heard) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in UnixListener::incoming(&listener) {
                let Ok(stream) = stream else { return };
                answer(stream, &tell);
            }
        });
        Self {
            _directory: directory,
            _temporary: temporary,
            socket,
            heard,
        }
    }

    /// The commands heard since the last time, past the negotiation.
    fn commands(&self) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(command) = self.heard.recv_timeout(QUIET) {
            if command != r#"{"execute":"qmp_capabilities"}"# {
                out.push(command);
            }
        }
        out
    }
}

/// One connection: the greeting, then an answer for each command -- an
/// event before it now and then, as QEMU sends them, a refusal for a card
/// it does not have, a picture for a screen dump -- but for a file named
/// `unwritten`, which it answers without writing -- and nothing at all for
/// the power button, which ends the connection unanswered.
fn answer(stream: UnixStream, tell: &mpsc::Sender<String>) {
    let mut writer = stream.try_clone().expect("cloned");
    let reader = BufReader::new(stream);
    let _ = writeln!(
        writer,
        r#"{{"QMP": {{"version": {{"qemu": {{"major": 10}}}}, "capabilities": []}}}}"#
    );
    for line in reader.lines() {
        let Ok(command) = line else { return };
        let _ = tell.send(command.clone());
        if command.contains("system_powerdown") {
            return;
        }
        if command.contains("nosuchcard") {
            let _ = writeln!(
                writer,
                r#"{{"error": {{"class": "DeviceNotFound", "desc": "no such card"}}}}"#
            );
            continue;
        }
        if let Some(file) = command
            .split_once(r#""filename":""#)
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(file, _)| file)
            .filter(|file| !file.contains("unwritten"))
        {
            // Two pixels of one colour, as QEMU writes a screen.
            let mut picture = b"P6\n2 1\n255\n".to_vec();
            picture.extend_from_slice(&[10, 20, 30, 10, 20, 30]);
            std::fs::write(file, picture).expect("the screen");
        }
        let _ = writeln!(
            writer,
            r#"{{"event": "RESET", "data": {{"guest": false}}}}"#
        );
        let _ = writeln!(writer, r#"{{"return": {{}}}}"#);
    }
}

#[test]
fn each_button_and_cable_is_asked_for_as_qmp_documents_it() {
    let fake = Fake::start("buttons");
    monitor::reset(&fake.socket).expect("reset");
    monitor::reboots_in_place(&fake.socket, true).expect("in place");
    monitor::reboots_in_place(&fake.socket, false).expect("ending");
    monitor::cable(&fake.socket, "card0", false).expect("pulled");
    monitor::cable(&fake.socket, "card0", true).expect("plugged");
    assert_eq!(
        fake.commands(),
        [
            r#"{"execute":"system_reset"}"#,
            r#"{"execute":"set-action","arguments":{"reboot":"reset"}}"#,
            r#"{"execute":"set-action","arguments":{"reboot":"shutdown"}}"#,
            r#"{"execute":"set_link","arguments":{"name":"card0","up":false}}"#,
            r#"{"execute":"set_link","arguments":{"name":"card0","up":true}}"#,
        ]
    );
}

#[test]
fn a_screen_dump_that_wrote_no_picture_is_said_by_its_file() {
    let fake = Fake::start("unwritten");
    let file = fake.socket.with_file_name("unwritten.ppm");
    let why = screen::shown(&fake.socket, &file)
        .expect_err("no picture")
        .to_string();
    assert!(why.starts_with(&format!("{}: ", file.display())), "{why}");
}

#[test]
fn a_refusal_or_no_answer_is_said_and_names_the_command() {
    let fake = Fake::start("refused");
    let refused = monitor::cable(&fake.socket, "nosuchcard", true)
        .expect_err("refused")
        .to_string();
    assert!(
        refused.starts_with("QMP refused {\"execute\":\"set_link\"")
            && refused.contains("DeviceNotFound"),
        "{refused}"
    );
    let unanswered = monitor::power_button(&fake.socket)
        .expect_err("closed")
        .to_string();
    assert_eq!(
        unanswered,
        r#"QMP closed before answering {"execute":"system_powerdown"}"#
    );
}

#[test]
fn keys_are_pressed_one_by_one_or_together_and_a_screen_is_read() {
    let fake = Fake::start("keys");
    screen::press(&fake.socket, &["y", "ret"]).expect("pressed");
    screen::press_together(&fake.socket, &["alt", "left"]).expect("pressed together");
    assert_eq!(
        fake.commands(),
        [
            r#"{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"y"}]}}"#,
            r#"{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"ret"}]}}"#,
            r#"{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"alt"},{"type":"qcode","data":"left"}]}}"#,
        ]
    );
    // A key that is not a name is refused before anything is sent.
    let refused = screen::press_together(&fake.socket, &["alt", "\"x"])
        .expect_err("no key")
        .to_string();
    assert_eq!(refused, r#""\"x" is not a key QEMU names"#);
    assert_eq!(fake.commands(), Vec::<String>::new());

    let file = fake.socket.with_file_name("screen.ppm");
    let picture = screen::shown(&fake.socket, &file).expect("a picture");
    assert_eq!(picture.commonest(), ([10, 20, 30], 1.0));
    assert_eq!(
        fake.commands(),
        [format!(
            r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
            file.display()
        )]
    );
}

#[test]
fn a_pointer_is_moved_and_a_drag_made_as_an_absolute_pointing_device_does() {
    let fake = Fake::start("pointer");
    let moved = |x: u32, y: u32| {
        format!(
            r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"abs","data":{{"axis":"x","value":{x}}}}},{{"type":"abs","data":{{"axis":"y","value":{y}}}}}]}}}}"#
        )
    };
    let button = |down: bool| {
        format!(
            r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"btn","data":{{"down":{down},"button":"left"}}}}]}}}}"#
        )
    };
    let mut qmp = monitor::Qmp::connect(&fake.socket).expect("QMP");
    // Each axis from 0 to 0x7fff across the screen: the far corner is the
    // largest value, the middle half of it.
    screen::point(&mut qmp, (1280, 800), (1280, 800)).expect("pointed");
    screen::point(&mut qmp, (640, 400), (1280, 800)).expect("pointed");
    assert_eq!(fake.commands(), [moved(32767, 32767), moved(16383, 16383)]);

    // Pressed where it starts, nudged 24 pixels across and let rest, moved
    // in 16 steps to where it ends, nudged the same, and let go: whatever
    // it drags moves by exactly the difference.
    screen::drag(&mut qmp, (320, 80), (160, 400), (1280, 800)).expect("dragged");
    let commands = fake.commands();
    assert_eq!(commands.len(), 20, "{commands:#?}");
    assert_eq!(
        commands[..3],
        [moved(8191, 3276), button(true), moved(8806, 3276)]
    );
    // Half way: (344 + 184) / 2 across, (80 + 400) / 2 down.
    assert_eq!(commands[10], moved(6758, 9830));
    assert_eq!(commands[18..], [moved(4710, 16383), button(false)]);
}

#[test]
fn a_key_is_held_down_and_let_go_as_its_own_events() {
    let fake = Fake::start("held");
    let mut qmp = monitor::Qmp::connect(&fake.socket).expect("QMP");
    screen::hold(&mut qmp, "alt", true).expect("held");
    screen::hold(&mut qmp, "alt", false).expect("let go");
    let key = |down: bool| {
        format!(
            r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"key","data":{{"down":{down},"key":{{"type":"qcode","data":"alt"}}}}}}]}}}}"#
        )
    };
    assert_eq!(fake.commands(), [key(true), key(false)]);
    // A name with more than a key in it is refused before QEMU is asked.
    assert!(screen::hold(&mut qmp, "alt\"}", true).is_err());
    assert_eq!(fake.commands(), Vec::<String>::new());
    // One QEMU refuses is said.
    assert!(screen::hold(&mut qmp, "nosuchcard", true).is_err());
    assert_eq!(fake.commands().len(), 1);
}

#[test]
fn a_button_is_held_let_go_and_clicked_as_qmp_documents_it() {
    let fake = Fake::start("buttons");
    let moved = |x: u32, y: u32| {
        format!(
            r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"abs","data":{{"axis":"x","value":{x}}}}},{{"type":"abs","data":{{"axis":"y","value":{y}}}}}]}}}}"#
        )
    };
    let button = |name: &str, down: bool| {
        format!(
            r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"btn","data":{{"down":{down},"button":"{name}"}}}}]}}}}"#
        )
    };
    let mut qmp = monitor::Qmp::connect(&fake.socket).expect("QMP");
    // Held down and let go where the pointer is, as a key is held.
    screen::hold_button(&mut qmp, screen::Button::Left, true).expect("held");
    screen::hold_button(&mut qmp, screen::Button::Left, false).expect("let go");
    assert_eq!(
        fake.commands(),
        [button("left", true), button("left", false)]
    );
    // Clicked twice with the middle button: moved, then pressed and let
    // go each time.
    screen::click(
        &mut qmp,
        (1280, 800),
        (1280, 800),
        screen::Button::Middle,
        2,
    )
    .expect("clicked");
    assert_eq!(
        fake.commands(),
        [
            moved(32767, 32767),
            button("middle", true),
            button("middle", false),
            button("middle", true),
            button("middle", false)
        ]
    );
}
