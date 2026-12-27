// SPDX-License-Identifier: Apache-2.0

//! A desktop machine's compositor under hostile clients (roadmap M12.1): a
//! client the test speaks to the person's session's compositor, as hostile
//! as the test makes it -- a flood of requests, more objects than a client
//! may hold -- ended alone, the session and its apps drawing on.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::time::Instant;

use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

use super::booted::tail;
use super::desktop::{SERVING, first_screen_that, until_logged_in};
use super::kept::said_on_the_console;

/// A client of the compositor in `ada`'s session, spoken to from the test:
/// `socat` joins the standard input and output of a login of hers, carried
/// by SSH, to the session's Wayland socket -- by its path in the session
/// unit's runtime directory, as the apps connect to it -- so that the
/// requests the test writes are a client's of the machine's compositor, as
/// hostile as the test makes them, and the events the compositor sends it
/// come back.
struct Hostile {
    /// The client's process on the machine, `socat`'s, as the
    /// compositor names it.
    pid: u32,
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
    /// announced it. What `socat` and SSH say goes to `said`, the login's
    /// process first, which `socat` becomes.
    fn connected(port: u16, key: &Path, said: &Path) -> Self {
        let mut login = atomos_testkit::run::command("ssh")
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
                    "echo \"process $$\" >&2; exec socat - UNIX-CONNECT:{}",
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
            pid: 0,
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
        // Said before `socat` started, which answered the registry since.
        let login = std::fs::read_to_string(said).unwrap_or_default();
        client.pid = login
            .lines()
            .find_map(|line| line.strip_prefix("process "))
            .and_then(|pid| pid.trim().parse().ok())
            .unwrap_or_else(|| panic!("the login said no process: {login}"));
        client
    }

    /// Writes `requests`; fails where the client is gone.
    fn write(&mut self, requests: &[u8]) {
        self.requests
            .write_all(requests)
            .expect("the client's requests written");
    }

    /// Every event the compositor sent the client, once `done` judges them
    /// whole or the connection ended: looked at again as the reader hands
    /// over more of them; fails naming `what` where neither comes.
    fn until(&mut self, what: &str, done: impl Fn(&[wire::Event]) -> bool) -> Vec<wire::Event> {
        let deadline = Instant::now() + Timeout::Boot.duration();
        loop {
            let events = wire::events(&self.sent);
            if done(&events) {
                return events;
            }
            // Each wait an answer's, none begun once the deadline passed.
            assert!(Instant::now() < deadline, "{what}: no answer: {events:?}");
            match atomos_testkit::waited::received(&self.heard, Timeout::Answer) {
                Ok(bytes) => self.sent.extend(bytes),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return events,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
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
        let _ = atomos_testkit::run::reaped(&mut self.login, Timeout::Answer);
    }
}

/// Hostile clients of the compositor on the machine, each ended alone
/// (roadmap M22.8): the program says first it was built to unwind -- the
/// `release-compositor` profile the release builds it with -- and what of
/// the processor time its clients are charged; a client that floods it
/// with requests, then one that holds more objects than it keeps for one,
/// are disconnected, each line naming the client's process and the bound
/// it passed, and those two are the only clients ended -- the second,
/// which made the compositor allocate while the session's memory was at
/// its bound, by its objects and not by the processor time the machine
/// took; the compositor serving when they came serves on, the screen
/// still showing the session's apps, kept as `survived.ppm` in `at`.
pub(crate) fn hostile_clients_end_alone(machine: &Machine, port: u16, key: &Path, at: &Path) {
    until_logged_in(machine, port, key);
    let console = plain(&machine.said());
    let served = console
        .lines()
        .filter(|line| line.contains(SERVING))
        .count();
    assert!(
        console
            .contains("a failure in one client's request ends that client alone: built to unwind"),
        "the compositor was not built to unwind\n{}",
        tail(&console)
    );
    // What a client's processor budget leaves out, and where from: the
    // session's control group's stalls; not the processors' times, which
    // the hardening baseline's `ProcSubset=pid` keeps from the compositor.
    let charged = console
        .lines()
        .find_map(|line| {
            line.split_once("a client is charged only ")
                .map(|(_, said)| said)
        })
        .unwrap_or_else(|| {
            panic!(
                "the compositor said not what it charges\n{}",
                tail(&console)
            )
        });
    let measured = charged
        .strip_prefix(
            "the processor time its requests used: the hypervisor's time left out, the \
             processors' steal not measured here; memory stalls left out as far as the thread \
             spent them in the kernel, the control group's stalls from \
             /sys/fs/cgroup/user.slice/",
        )
        .and_then(|group| group.strip_suffix("/memory.pressure"));
    assert!(measured.is_some(), "the compositor charges {charged}");
    let flood = a_flood_is_ended(machine, port, key, at);
    let objects = a_client_past_its_objects_is_ended(machine, port, key, at);
    let console = plain(&machine.said());
    assert_eq!(
        ended(&console),
        [
            (Some(flood), Bound::Processor),
            (Some(objects), Bound::Objects)
        ],
        "the clients ended are not the hostile ones alone\n{}",
        tail(&console)
    );
    // The compositor serving when they came serves on: it never said so
    // again, and the session's apps are still on the screen.
    let console = plain(&machine.said());
    assert_eq!(
        console
            .lines()
            .filter(|line| line.contains(SERVING))
            .count(),
        served,
        "the compositor started again\n{}",
        tail(&console)
    );
    // Waited for, not waited to settle: every app of the kit is open, and
    // the System Monitor's graphs, where no wider window lies above it,
    // show, redrawn each second.
    let survived = first_screen_that(
        machine,
        "the session's apps after the hostile clients",
        |picture| picture.share_of(BACKGROUND, 2) < 0.95,
    );
    let picture = at.join("survived.ppm");
    std::fs::write(&picture, survived.ppm()).expect("the picture kept");
    println!(
        "the session after the hostile clients: {}",
        picture.display()
    );
}

/// The bound a client was ended for, as the compositor's line says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// The processor time of one dispatch, or of its dispatches within the
    /// window.
    Processor,
    /// The objects one client may hold.
    Objects,
    /// Another: a failure in serving it.
    Other,
}

/// The clients the compositor ended, as the console says them: each
/// one's process, where the compositor knew it, and the bound it passed,
/// in order.
fn ended(console: &str) -> Vec<(Option<u32>, Bound)> {
    console
        .lines()
        .filter_map(|line| {
            let (who, why) = line.split_once(" was disconnected: ")?;
            let pid = match who.rsplit_once("the client of process ") {
                Some((_, pid)) => Some(pid.parse().ok()?),
                None if who.ends_with("a client") => None,
                None => return None,
            };
            let bound = if why.starts_with("one dispatch of its requests kept the compositor for ")
                || why.starts_with("its dispatches kept the compositor for ")
            {
                Bound::Processor
            } else if why.starts_with("it held ") {
                Bound::Objects
            } else {
                Bound::Other
            };
            Some((pid, bound))
        })
        .collect()
}

/// A client that floods the compositor is disconnected, said on the
/// console with its process: a surface, and a region of a thousand
/// rectangles set as its opaque region without end -- each request makes
/// the compositor copy the region, which costs it far more than writing the
/// request costs the client, so that its socket never runs empty. Its
/// process.
fn a_flood_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) -> u32 {
    let Hostile {
        pid,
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
    // The writer says on a channel how its write failed, as it fails.
    let (failed, failure) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let mut written = requests.write_all(&made);
        while written.is_ok() {
            written = requests.write_all(&opaque);
        }
        if let Err(error) = written {
            // Unheard where the test failed first.
            let _ = failed.send(error.kind());
        }
    });
    let error = atomos_testkit::waited::received(&failure, Timeout::Boot).unwrap_or_else(|_| {
        panic!(
            "the flooding client was never disconnected\n{}",
            tail(&plain(&machine.said()))
        )
    });
    writer.join().expect("the writer");
    assert_eq!(error, std::io::ErrorKind::BrokenPipe);
    let _killed = login.kill();
<<<<<<< 0f483eae02
    let _ = atomos_testkit::run::reaped(&mut login, Timeout::Answer);
    said_on_the_console(
||||||| 9cf6fc58702b
    let _ = login.wait();
    said_on_the_console(
=======
    let _ = login.wait();
    // Its line names the kind of request its time went to most: the copy
    // of the region it asks for without end.
    let line = said_on_the_console(
>>>>>>> caa90019f4
        machine,
        &[&format!("the client of process {pid} was disconnected: ")],
        Timeout::Boot,
    );
    assert!(
        line.contains(" ms accounted, wl_surface.set_opaque_region took "),
        "{line}"
    );
    pid
}

/// A client past the objects the compositor keeps for one is told
/// `wl_display.no_memory` and disconnected, said on the console:
/// `wl_display`, the registry, the compositor, a surface and the regions,
/// the bound filled a recount's worth at a time, each answered and a
/// quarter of the window apart, so that no dispatch comes near the
/// deadline and the client is not taken for one that hogs the compositor;
/// then one region more. Its process.
fn a_client_past_its_objects_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) -> u32 {
    let mut client = Hostile::connected(port, key, &at.join("objects.said"));
    let pid = client.pid;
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
        #[expect(
            clippy::disallowed_methods,
            reason = "the hostile client's own pacing, the case's subject: a quarter of the dispatch window between its batches, so that no dispatch comes near the deadline"
        )]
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
        &[&format!(
            "the client of process {pid} was disconnected: it held {} objects, past the {} a \
             client may",
            quota::OBJECTS + 1,
            quota::OBJECTS
        )],
        Timeout::Boot,
    );
    pid
}
<<<<<<< 0f483eae02
||||||| 9cf6fc58702b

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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a line on the serial console, the console's log read again every half second; the event it should wait on instead: the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
}
=======

/// Waits until the console has a line with `what` in it, whole: the line.
/// A line is whole once its end was written -- the console is read while
/// QEMU writes it, and a long line can be read half written.
fn said_on_the_console(machine: &Machine, what: &str) -> String {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let console = plain(&machine.said());
        if let Some(line) = console
            .split_inclusive('\n')
            .filter_map(|line| line.strip_suffix('\n'))
            .find(|line| line.contains(what))
        {
            println!("{line}");
            return line.trim_end_matches('\r').to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "the console never said {what:?}\n{}",
            tail(&console)
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a line on the serial console, the console's log read again every half second; the event it should wait on instead: the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
}
>>>>>>> caa90019f4
