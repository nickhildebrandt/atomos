// SPDX-License-Identifier: Apache-2.0

//! A desktop machine as its person finds it (roadmap M12.1): started under
//! Secure Boot straight into the person's session, the compositor serving
//! on the machine's screen within a bound, and every app of the kit drawing
//! its window there -- each held, alone on the screen, to a reference
//! picture of the screen.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

use super::booted::tail;
use super::building::{built_with_its_desktop, enrolled_firmware, signing_keys, started_from};
use super::kept::with_ssh_forwarded;
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in};
use super::vm::{changed_in_its_project, looked_up_by_nobody};
use crate::common::fixtures::edited;

/// What the compositor shows where no window is: `#241f31`, the darkest
/// colour of GNOME's default background (`atomos_compositor::paint`).
pub(crate) const BACKGROUND: [u8; 3] = [0x24, 0x1f, 0x31];

/// The longest the compositor may take from the kernel's start to serving
/// on the machine's screen. Measured: 7.1 s on atomos-build5 (2026-12-21,
/// KVM, 2 processors and 3 GiB for the guest, Mesa's softpipe); the bound
/// is about four times that, for a build VM under the load of other
/// tests.
pub(crate) const SERVED_WITHIN: Duration = Duration::from_secs(30);

/// How far a channel of a pixel may be from the reference's and the pixel
/// still be the same: Mesa's software rasteriser rounds its antialiasing by
/// the processor's vector unit, which differs between the VMs the test runs
/// on; nothing a person sees differs by this much.
const SLACK: u8 = 8;

/// The machine: the bounded fixture -- `ada` a person with a key the test
/// makes, logged in to over SSH -- with a desktop session for her, and
/// `socat`, which joins a hostile client the test speaks to the session's
/// compositor ([`hostile_clients_end_alone`]).
/// Answers the machine, booted, the port its SSH is forwarded to, and the
/// key.
pub(crate) fn a_desktop_machine(at: &Path) -> (Machine, u16, PathBuf) {
    let key = at.join("key");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "desktop@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        format!(
            "{}\ndesktop:\n  users: [ada]\npackages: [socat]\n",
            edited(&fixture, EXAMPLE_KEY, public.trim())
        )
    });
    looked_up_by_nobody(at);
    signing_keys(&at.join("keys"));
    let disk = built_with_its_desktop(at, &configuration.display().to_string());
    let file = at.join("desktop.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                disks: vec![booted_from(&started_from(at))],
                ports: vec![asked(at)],
                ..its_hardware(at, network)
            },
        )
    });
    (machine, port, key)
}

/// The machine's hardware, with no disk yet, its one card plugged into
/// `network`: memory and processors for the software rasteriser, a screen
/// for the compositor to serve on, and the card in the slot the bounded
/// fixture binds its `lan` to (`pci-0000:00:10.0`) -- the same for every
/// boot of it, the one broken again too, so that what it claims of its
/// screen and its network is there.
pub(crate) fn its_hardware(at: &Path, network: machine::Network) -> machine::Machine {
    machine::Machine {
        memory: machine::mebibytes(3072),
        processors: std::num::NonZeroU32::new(2).expect("two"),
        cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
        display: machine::Display::Vga,
        ..described(at)
    }
}

/// How many pictures a second apart are the same once the screen is still:
/// four, three seconds, so that a text cursor still blinking -- GTK blinks
/// it every 1.2 seconds for the first ten after a window has the focus --
/// is not taken for a still screen.
const STILL: usize = 4;

/// The screen once it is still: [`STILL`] pictures a second apart the same.
fn settled(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Boot.duration();
    let mut same = 0;
    let mut before: Option<Picture> = None;
    loop {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_journal::said(&error)));
        if before
            .as_ref()
            .is_some_and(|before| before.differing(&now, 0) == Some(0))
        {
            same += 1;
            if same + 1 >= STILL {
                return now;
            }
        } else {
            same = 0;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the screen did not settle\n{}",
            tail(&plain(&machine.said()))
        );
        before = Some(now);
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Keys pressed in an app's window before its picture is taken: the Clocks
/// open on the World page, which shows the time of day with no world clock,
/// and a picture of the time is a picture of the moment it was taken; so
/// the Alarms page, `Alt+2`, whose empty state is the same at any hour.
const BEFORE_THE_PICTURE: &[(&str, &[&str])] = &[("atomos-clocks", &["alt", "2"])];

/// What the compositor says once it serves, on the machine's screen.
const SERVING: &str = "serving wayland-1 on DISPLAY-1, 1280x800";

/// Waits until the compositor says it serves on the machine's screen, and
/// answers when it said so, by the kernel's clock: the time from the
/// kernel's start to the desktop's, as the journal stamps the line on the
/// console.
pub(crate) fn served(machine: &Machine) -> Duration {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let said = plain(&machine.said());
        if let Some(at) = said
            .lines()
            .find(|line| line.contains(SERVING))
            .and_then(kernel_time)
        {
            return at;
        }
        assert!(
            Instant::now() < deadline,
            "the compositor never said it serves on the screen\n{}",
            tail(&said)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The kernel's time a console line is stamped with, `[    7.075637] ...`.
fn kernel_time(line: &str) -> Option<Duration> {
    let stamp = line.trim_start().strip_prefix('[')?.split_once(']')?.0;
    stamp
        .trim()
        .parse::<f64>()
        .ok()
        .map(Duration::from_secs_f64)
}

/// Runs `script` as `ada`, in a login of hers, and fails saying `what`
/// where it fails.
fn as_ada(port: u16, key: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in(port, key, script);
    assert!(ran, "{what}: {said}");
    said
}

/// A client of the compositor in `ada`'s session, spoken to from the test:
/// `socat` joins the standard input and output of a login of hers, carried
/// by SSH, to the session's Wayland socket -- by its path in the session
/// unit's runtime directory, as the apps connect to it -- so that the
/// requests the test writes are a client's of the machine's compositor, as
/// hostile as the test makes them, and the events the compositor sends it
/// come back.
struct Hostile {
    /// The login, ended with the client.
    login: std::process::Child,
    /// The client's requests, written into the login.
    requests: std::process::ChildStdin,
    /// What the compositor sends the client, as it comes.
    heard: std::sync::mpsc::Receiver<Vec<u8>>,
    /// Everything it sent so far.
    sent: Vec<u8>,
}

impl Hostile {
    /// A client connected, its registry asked for as id 2, and the
    /// compositor's `wl_compositor` bound as id 3 once the registry
    /// announced it. What `socat` and SSH say goes to `said`.
    fn connected(port: u16, key: &Path, said: &Path) -> Self {
        let mut login = Command::new("ssh")
            .arg("-i")
            .arg(key)
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-p",
                &port.to_string(),
                "ada@127.0.0.1",
                &format!(
                    "exec socat - UNIX-CONNECT:{}",
                    atomos_modules::desktop::SOCKET
                ),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::fs::File::create(said).expect("a file for what it says"))
            .spawn()
            .expect("ssh runs; the effect stage checks that it is installed");
        let requests = login.stdin.take().expect("its input");
        let mut events = login.stdout.take().expect("its output");
        let (send, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(read @ 1..) = events.read(&mut buffer) {
                if send
                    .send(buffer.get(..read).unwrap_or_default().to_vec())
                    .is_err()
                {
                    return;
                }
            }
        });
        let mut client = Self {
            login,
            requests,
            heard,
            sent: Vec::new(),
        };
        client.write(&[wire::get_registry(2), wire::sync(3)].concat());
        let heard = client.until("the registry's globals", |events| {
            events
                .iter()
                .any(|event| (event.object, event.opcode) == (wire::DISPLAY, 1))
        });
        let (name, _, _) = wire::globals(&heard, 2)
            .into_iter()
            .find(|(_, interface, _)| interface == "wl_compositor")
            .unwrap_or_else(|| {
                panic!(
                    "no compositor announced: heard {heard:?}; the login said: {}",
                    std::fs::read_to_string(said).unwrap_or_default()
                )
            });
        client.write(&wire::bind(2, name, "wl_compositor", 4, 3));
        client
    }

    /// Writes `requests`; fails where the client is gone.
    fn write(&mut self, requests: &[u8]) {
        self.requests
            .write_all(requests)
            .expect("the client's requests written");
    }

    /// Every event the compositor sent the client, once `done` judges them
    /// whole or the connection ended; fails naming `what` where neither
    /// comes.
    fn until(&mut self, what: &str, done: impl Fn(&[wire::Event]) -> bool) -> Vec<wire::Event> {
        let deadline = Instant::now() + Timeout::Boot.duration();
        loop {
            let ended = loop {
                match self.heard.try_recv() {
                    Ok(bytes) => self.sent.extend(bytes),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break false,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break true,
                }
            };
            let events = wire::events(&self.sent);
            if ended || done(&events) {
                return events;
            }
            assert!(Instant::now() < deadline, "{what}: no answer: {events:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Asks for a `wl_display.sync` on the new object `callback` and waits
    /// for its answer: `None`, or the `wl_display.error` the client was told
    /// first.
    fn answered(&mut self, callback: u32) -> Option<(u32, String)> {
        // Written in vain once the client was ended; the error is still read.
        let _asked = self.requests.write_all(&wire::sync(callback));
        let events = self.until(&format!("the callback {callback}"), |events| {
            wire::error(events).is_some()
                || events
                    .iter()
                    .any(|event| (event.object, event.opcode) == (callback, 0))
        });
        wire::error(&events)
    }

    /// Ends the login, and with it the client.
    fn hang_up(mut self) {
        drop(self.requests);
        let _killed = self.login.kill();
        let _ = self.login.wait();
    }
}

/// Hostile clients of the compositor on the machine, each ended alone
/// (roadmap M22.8): the program says first it was built to unwind -- the
/// `release-compositor` profile the release builds it with -- and a client
/// that floods it with requests, then one that holds more objects than it
/// keeps for one, are disconnected, said on the console; the compositor
/// that served at the start serves on, the screen still showing the
/// session's apps, kept as `survived.ppm` in `at`.
pub(crate) fn hostile_clients_end_alone(machine: &Machine, port: u16, key: &Path, at: &Path) {
    until_logged_in(machine, port, key);
    let console = plain(&machine.said());
    assert!(
        console
            .contains("a failure in one client's request ends that client alone: built to unwind"),
        "the compositor was not built to unwind\n{}",
        tail(&console)
    );
    a_flood_is_ended(machine, port, key, at);
    a_client_past_its_objects_is_ended(machine, port, key, at);
    // The compositor that served at the start serves on: it never said so
    // again, and the session's apps are still on the screen.
    let console = plain(&machine.said());
    assert_eq!(
        console
            .lines()
            .filter(|line| line.contains(SERVING))
            .count(),
        1,
        "the compositor started again\n{}",
        tail(&console)
    );
    let survived = settled(machine, "the session after the hostile clients");
    let picture = at.join("survived.ppm");
    std::fs::write(&picture, survived.ppm()).expect("the picture kept");
    println!(
        "the session after the hostile clients: {}",
        picture.display()
    );
    assert!(
        survived.share_of(BACKGROUND, 2) < 0.95,
        "the session's apps are gone from the screen: mostly {:?}, kept at {}",
        survived.commonest(),
        picture.display()
    );
}

/// A client that floods the compositor is disconnected, said on the
/// console: a surface, and a region of a thousand rectangles set as its
/// opaque region without end -- each request makes the compositor copy the
/// region, which costs it far more than writing the request costs the
/// client, so that its socket never runs empty.
fn a_flood_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) {
    let Hostile {
        mut login,
        mut requests,
        ..
    } = Hostile::connected(port, key, &at.join("flood.said"));
    let mut made = wire::message(3, 0, &[4]);
    made.extend(wire::message(3, 1, &[5]));
    for rectangle in 0..1000 {
        made.extend(wire::message(5, 1, &[rectangle * 2, 0, 1, 1]));
    }
    let opaque = wire::message(4, 4, &[5]).repeat(256);
    let writer = std::thread::spawn(move || {
        if let Err(error) = requests.write_all(&made) {
            return error.kind();
        }
        loop {
            if let Err(error) = requests.write_all(&opaque) {
                return error.kind();
            }
        }
    });
    let deadline = Instant::now() + Timeout::Boot.duration();
    while !writer.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the flooding client was never disconnected\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        writer.join().expect("the writer"),
        std::io::ErrorKind::BrokenPipe
    );
    let _killed = login.kill();
    let _ = login.wait();
    said_on_the_console(
        machine,
        "was disconnected: it kept the compositor reading its requests for ",
    );
}

/// A client past the objects the compositor keeps for one is told
/// `wl_display.no_memory` and disconnected, said on the console:
/// `wl_display`, the registry, the compositor, a surface and the regions,
/// the bound filled a recount's worth at a time, each answered and a
/// quarter of the window apart, so that no dispatch comes near the
/// deadline and the client is not taken for one that hogs the compositor;
/// then one region more.
fn a_client_past_its_objects_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) {
    let mut client = Hostile::connected(port, key, &at.join("objects.said"));
    client.write(&wire::message(3, 0, &[4]));
    let regions = u32::try_from(quota::OBJECTS - 4).expect("ids");
    let ids: Vec<u32> = (5..5 + regions).collect();
    for chunk in ids.chunks(clients::RECOUNT) {
        let made: Vec<u8> = chunk
            .iter()
            .flat_map(|id| wire::message(3, 1, &[*id]))
            .collect();
        client.write(&made);
        let callback = chunk.last().expect("a region") + 1;
        assert_eq!(client.answered(callback), None);
        std::thread::sleep(quota::DISPATCH_WINDOW / 4);
    }
    // Messages enough that the client is counted again, each of which
    // makes nothing: `wl_surface.set_buffer_scale`.
    let counted = wire::message(4, 8, &[1]).repeat(clients::RECOUNT);
    client.write(&counted);
    assert_eq!(client.answered(5 + regions), None);
    let mut past = wire::message(3, 1, &[5 + regions]);
    past.extend(&counted);
    client.write(&past);
    assert_eq!(
        client.answered(6 + regions),
        Some((
            2,
            "the client holds more objects than the compositor keeps for one".to_owned()
        ))
    );
    client.hang_up();
    said_on_the_console(
        machine,
        &format!(
            "was disconnected: it held {} objects, past the {} a client may",
            quota::OBJECTS + 1,
            quota::OBJECTS
        ),
    );
}

/// Waits until the console has a line with `what` in it.
fn said_on_the_console(machine: &Machine, what: &str) {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let console = plain(&machine.said());
        if let Some(line) = console.lines().find(|line| line.contains(what)) {
            println!("{line}");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the console never said {what:?}\n{}",
            tail(&console)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Waits until `ada` can log in over SSH.
fn until_logged_in(machine: &Machine, port: u16, key: &Path) {
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "ada could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// Every app of the kit, started alone in the session by `ada`'s service
/// manager, draws its window: the screen, once still, is held to the app's
/// reference picture. The apps the session started are stopped first, so
/// that each is alone on the screen.
pub(crate) fn every_app_draws(machine: &Machine, port: u16, key: &Path) {
    until_logged_in(machine, port, key);
    let units: Vec<String> = atomos_config::schema::desktop::APPS
        .iter()
        .map(|app| format!("app-{}.service", app.identifier))
        .collect();
    // The session started every one: each is running.
    let running = as_ada(
        port,
        key,
        &format!("systemctl --user is-active {}", units.join(" ")),
        "the session's apps are not all running",
    );
    assert_eq!(
        running.lines().filter(|line| *line == "active").count(),
        units.len(),
        "{running}"
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", units.join(" ")),
        "the apps could not be stopped",
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        empty.share_of(BACKGROUND, 2) > 0.99,
        "the screen is not the compositor's background alone: mostly {:?}",
        empty.commonest()
    );
    let references = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/desktop");
    for (app, unit) in atomos_config::schema::desktop::APPS.iter().zip(&units) {
        as_ada(
            port,
            key,
            &format!("systemctl --user start {unit}"),
            &format!("{} could not be started", app.program),
        );
        // Drawn: the screen is the background no more, and still.
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, app.program);
            if shown.share_of(BACKGROUND, 2) < 0.95 {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{} drew no window\n{}",
                app.program,
                tail(&plain(&machine.said()))
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        let drawn = match BEFORE_THE_PICTURE
            .iter()
            .find(|(program, _)| *program == app.program)
        {
            Some((_, keys)) => {
                machine
                    .press_together(keys)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                settled(machine, app.program)
            }
            None => drawn,
        };
        let reference = references.join(format!("{}.ppm.gz", app.program));
        let differing = atomos_testkit::screen::held_to(&drawn, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        println!(
            "{}: {differing:?} pixel(s) differ from its reference",
            app.program
        );
        assert_eq!(
            differing,
            Some(0),
            "{} drew other than {}: look at the screen with ATOMOS_BLESS=1, and keep it \
             where it is meant",
            app.program,
            reference.display()
        );
        as_ada(
            port,
            key,
            &format!("systemctl --user stop {unit}"),
            &format!("{} could not be stopped", app.program),
        );
        let _ = settled(machine, "the app gone");
    }
}

#[test]
fn a_console_line_s_stamp_is_the_kernel_s_time() {
    assert_eq!(
        kernel_time("[    7.075637] env[611]: serving wayland-1"),
        Some(Duration::from_secs_f64(7.075_637))
    );
    assert_eq!(kernel_time("env[611]: serving wayland-1"), None);
    assert_eq!(kernel_time("[ soon ] serving"), None);
}
