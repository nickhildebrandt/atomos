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
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    BOUND, CLIENT_PID, COMPOSITOR_CLIENT_CHARGING, COMPOSITOR_CLIENT_DISCONNECTED,
    COMPOSITOR_CLIENT_FAILURES_CONTAINED, COMPOSITOR_SERVING, STALLS_FROM, STEAL_FROM,
};
use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

use super::booted::tail;
use super::compositor::{self, CompositorEntry};
use super::desktop::first_screen_that;
use super::desktop_apps::{apps_running, every_app_opened};
use super::desktop_served::serves_the_screen;

/// A client of the compositor in `ada`'s session, spoken to from the test:
/// `socat` joins the standard input and output of a login of hers, carried
/// by SSH, to the session's Wayland socket -- by its path in the session
/// unit's runtime directory, as the apps connect to it -- so that the
/// requests the test writes are a client's of the machine's compositor, as
/// hostile as the test makes them, and the events the compositor sends it
/// come back.
pub(crate) struct Hostile {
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
    /// Whether its connection ended: the login's output closed.
    ended: bool,
    /// The one bound of the case the client is made for, from its
    /// connection on: every answer it waits for comes by then.
    deadline: Instant,
    /// The round trip of each batch it sent at its own pace
    /// ([`Hostile::paced`]).
    round_trips: Vec<Duration>,
}

/// What the compositor did with a batch of requests a client sent
/// ([`Hostile::batch`]).
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// The batch's `wl_display.sync` was answered, and no error told.
    Answered,
    /// The client was told this `wl_display.error`: its code and its
    /// message.
    Told(u32, String),
    /// Its connection ended with no error told.
    Ended,
}

/// The most bytes the test writes at once into a client's login: a pipe,
/// whose write of at most `PIPE_BUF` bytes -- 4,096 on Linux, pipe(7) -- is
/// atomic, never interleaved with another and there whole once written.
/// SSH, its server and `socat` read with buffers of 16 and 8 KiB, so a
/// batch this long reaches the compositor's socket as one piece, which the
/// compositor reads in one dispatch: the test sends nothing past a batch
/// it has not heard answered, so that where the compositor ends the client
/// at a batch, nothing is left for `socat` to write. `socat` ends at its
/// first write that fails, without passing on what it read before: in
/// stack 2b's run of 2026-12-29 the compositor ended the client past its
/// objects, said so, and told it `wl_display.no_memory`, while `socat`
/// still wrote the test's next requests -- "E write(5, ..., 8192): Broken
/// pipe" -- and the error never reached the test.
const WHOLE: usize = 4096;

/// How many times a batch's round trip a client the test means to make
/// many objects waits after it, before its next ([`Hostile::paced`]): the
/// compositor spends on a batch at most the time from its write to its
/// answer, so the client keeps the compositor for at most a sixteenth of
/// the time that passes -- half of the [`quota::DISPATCH_TIME`] in each
/// [`quota::DISPATCH_WINDOW`] that the compositor grants a client, an
/// eighth. The compositor counts its processor time, the hypervisor's
/// among it where a loaded host keeps the machine's processors waiting
/// (its kernel has no `CONFIG_PARAVIRT_TIME_ACCOUNTING`, and the hardening
/// baseline keeps `/proc/stat`'s steal from it); the round trip grows with
/// it, and the client waits the longer.
const IDLE_ROUND_TRIPS: u32 = 15;

impl Hostile {
    /// A client connected, its registry asked for as id 2, and the
    /// compositor's `wl_compositor` bound as id 3 once the registry
    /// announced it. What `socat` and SSH say goes to `said`, the login's
    /// process first, which `socat` becomes.
    pub(crate) fn connected(port: u16, key: &Path, said: &Path) -> Self {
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
                super::login::CONNECT_TIMEOUT,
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
            ended: false,
            deadline: Instant::now() + Timeout::Scenario.duration(),
            round_trips: Vec::new(),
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
    /// whole or the connection ended, each as it arrives; fails naming
    /// `what` where neither comes within the case's bound.
    fn until(&mut self, what: &str, done: impl Fn(&[wire::Event]) -> bool) -> Vec<wire::Event> {
        loop {
            let events = wire::events(&self.sent);
            if self.ended || done(&events) {
                return events;
            }
            let left = self.deadline.saturating_duration_since(Instant::now());
            match self.heard.recv_timeout(left) {
                Ok(bytes) => self.sent.extend(bytes),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => self.ended = true,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    panic!("{what}: no answer within the case's bound: {events:?}")
                }
            }
        }
    }

    /// Writes `requests` and a `wl_display.sync` on the new object
    /// `callback` after them, in one write of at most [`WHOLE`] bytes, and
    /// waits for the compositor's answer: this sync's -- the id's `done`
    /// among the events heard since, an id being used again once it was
    /// answered --, an error it told the client, or the end of the
    /// connection.
    fn batch(&mut self, requests: &[u8], callback: u32) -> Answer {
        let mut bytes = requests.to_vec();
        bytes.extend(wire::sync(callback));
        assert!(bytes.len() <= WHOLE, "a batch of {} bytes", bytes.len());
        // The events heard whole before it: those after are its answer's.
        let before = wire::events(&self.sent).len();
        let answered = |events: &[wire::Event]| {
            events
                .iter()
                .skip(before)
                .any(|event| (event.object, event.opcode) == (callback, 0))
        };
        // Written in vain once the client was ended; what it was told is
        // still read.
        let _asked = self.requests.write_all(&bytes);
        let events = self.until(&format!("the callback {callback}"), |events| {
            wire::error(events).is_some() || answered(events)
        });
        match wire::error(&events) {
            Some((code, message)) => Answer::Told(code, message),
            None if answered(&events) => Answer::Answered,
            None => Answer::Ended,
        }
    }

    /// [`Hostile::batch`], and where it was answered a pause of
    /// [`IDLE_ROUND_TRIPS`] times its round trip: the client's own pace.
    fn paced(&mut self, requests: &[u8], callback: u32) -> Answer {
        let sent = Instant::now();
        let answer = self.batch(requests, callback);
        let round_trip = sent.elapsed();
        self.round_trips.push(round_trip);
        if answer == Answer::Answered {
            #[expect(
                clippy::disallowed_methods,
                reason = "the hostile client's own pace, the case's subject: idle for fifteen times the round trip the compositor answered a batch in, so that a client that only makes many objects keeps to a sixteenth of the compositor's time, half of what a client is granted"
            )]
            std::thread::sleep(round_trip * IDLE_ROUND_TRIPS);
        }
        answer
    }

    /// Ends the login, and with it the client.
    pub(crate) fn hang_up(mut self) {
        drop(self.requests);
        let _killed = self.login.kill();
        let _ = self.login.wait();
    }
}

/// Hostile clients of the compositor on the machine, each ended alone
/// (roadmap M22.8): the program says first it was built to unwind -- the
/// `release-compositor` profile the release builds it with -- and what of
/// the processor time its clients are charged; a client that floods it
/// with requests, then one that holds more objects than it keeps for one,
/// are disconnected, each entry naming the client's process and the bound
/// it passed, and those two are the only clients ended -- the second,
/// which made the compositor allocate while the session's memory was at
/// its bound, by its objects and not by the processor time the machine
/// took; the compositor serving when they came serves on, every app of
/// the kit still running and the screen still showing the session's apps,
/// kept as `survived.ppm` in `at`. Every app of the kit is opened first,
/// each by its name on the session bus as a launcher opens it
/// ([`every_app_opened`]): the session opens none by itself. The
/// compositor's entries are read by root, with the key the build made in
/// `at`.
pub(crate) fn hostile_clients_end_alone(machine: &Machine, port: u16, key: &Path, at: &Path) {
    let mut opened = every_app_opened(machine, port, key);
    opened.sort();
    let root = at.join("keys/ssh-root");
    let said = |messages: &[&atomos_journal::message::Message]| {
        compositor::read_by_root(port, &root, messages)
            .unwrap_or_else(|| panic!("the compositor's journal could not be read"))
    };
    let serving = |entries: &[CompositorEntry]| {
        entries
            .iter()
            .filter(|entry| serves_the_screen(entry))
            .count()
    };
    let served = serving(&said(&[&COMPOSITOR_SERVING]));
    let started = said(&[
        &COMPOSITOR_CLIENT_FAILURES_CONTAINED,
        &COMPOSITOR_CLIENT_CHARGING,
    ]);
    assert!(
        compositor::first(&started, &COMPOSITOR_CLIENT_FAILURES_CONTAINED).is_some(),
        "the compositor was not built to unwind\n{}",
        compositor::Listing(&started)
    );
    // What a client's processor budget leaves out, and where from: the
    // session's control group's stalls; not the processors' times, which
    // the hardening baseline's `ProcSubset=pid` keeps from the compositor.
    let charged = compositor::first(&started, &COMPOSITOR_CLIENT_CHARGING).unwrap_or_else(|| {
        panic!(
            "the compositor said not what it charges\n{}",
            compositor::Listing(&started)
        )
    });
    let stalls = charged.field(&STALLS_FROM);
    let measured = stalls.first().and_then(|stalls| {
        stalls
            .strip_prefix("/sys/fs/cgroup/user.slice/")?
            .strip_suffix("/memory.pressure")
    });
    assert!(
        charged.field(&STEAL_FROM).is_empty() && stalls.len() == 1 && measured.is_some(),
        "the compositor charges {charged:?}"
    );
    let flood = a_flood_is_ended(machine, (port, &root), key, at);
    let objects = a_client_past_its_objects_is_ended(machine, (port, &root), key, at);
    let disconnected = said(&[&COMPOSITOR_CLIENT_DISCONNECTED]);
    assert_eq!(
        ended(&disconnected),
        [
            (Some(flood), Bound::Processor),
            (Some(objects), Bound::Objects)
        ],
        "the clients ended are not the hostile ones alone\n{}",
        compositor::Listing(&disconnected)
    );
    // The compositor serving when they came serves on: it never said so
    // again, and the session's apps are still on the screen.
    let afterwards = said(&[&COMPOSITOR_SERVING]);
    assert_eq!(
        serving(&afterwards),
        served,
        "the compositor started again\n{}",
        compositor::Listing(&afterwards)
    );
    // Every app of the kit opened still runs, the exact set.
    assert_eq!(
        apps_running(port, key),
        opened,
        "the apps open as the hostile clients came are not all running after them"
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

/// The bound a client was ended for, as the compositor's entry names it
/// ([`BOUND`]).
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

/// The clients the compositor ended, as its entries of
/// [`COMPOSITOR_CLIENT_DISCONNECTED`] among `entries` name them by their
/// fields: each one's process ([`CLIENT_PID`]), where the compositor knew
/// it, and the bound it passed ([`BOUND`]), in order.
fn ended(entries: &[CompositorEntry]) -> Vec<(Option<u32>, Bound)> {
    compositor::of(entries, &COMPOSITOR_CLIENT_DISCONNECTED)
        .into_iter()
        .map(|entry| {
            let pid = match entry.field(&CLIENT_PID).as_slice() {
                [pid] => pid.parse().ok(),
                _ => None,
            };
            let bound = match entry.field(&BOUND).as_slice() {
                ["dispatch" | "window"] => Bound::Processor,
                ["objects"] => Bound::Objects,
                _ => Bound::Other,
            };
            (pid, bound)
        })
        .collect()
}

/// A client that floods the compositor is disconnected, said in its entry
/// with its process, read by root through `port` with `root`'s key: a
/// surface, and a region of a thousand rectangles set as its opaque region
/// without end, as fast as its login carries the requests. It is ended for
/// its processor time: by one dispatch's deadline where it keeps its socket
/// full, or by its window where the compositor drains the socket between
/// its writes -- which of the two is the host's speed, no part of the
/// claim. The client's writes end where the compositor shut its socket,
/// within the case's one bound. Its process.
fn a_flood_is_ended(machine: &Machine, (port, root): (u16, &Path), key: &Path, at: &Path) -> u32 {
    let Hostile {
        pid,
        mut login,
        mut requests,
        deadline,
        ..
    } = Hostile::connected(port, key, &at.join("flood.said"));
    let mut made = wire::message(3, 0, &[4]);
    made.extend(wire::message(3, 1, &[5]));
    for rectangle in 0..1000 {
        made.extend(wire::message(5, 1, &[rectangle * 2, 0, 1, 1]));
    }
    let opaque = wire::message(4, 4, &[5]).repeat(256);
    let (failed, failure) = std::sync::mpsc::channel();
    let _writer = std::thread::spawn(move || {
        let mut written = requests.write_all(&made);
        while written.is_ok() {
            written = requests.write_all(&opaque);
        }
        // The test gone, nobody reads the failure.
        let _told = failed.send(written.err().map(|error| error.kind()));
    });
    let left = deadline.saturating_duration_since(Instant::now());
    let written = failure.recv_timeout(left).unwrap_or_else(|_| {
        panic!(
            "the flooding client was never disconnected\n{}",
            tail(&plain(&machine.said()))
        )
    });
    assert_eq!(written, Some(std::io::ErrorKind::BrokenPipe));
    let _killed = login.kill();
    let _ = login.wait();
    // Its entry, of a bound of its processor time, names the kind of
    // request its time went to most: the one it sends without end.
    let entry = disconnected(machine, (port, root), (pid, deadline));
    assert!(
        matches!(entry.field(&BOUND).as_slice(), ["dispatch" | "window"]),
        "{entry:?}"
    );
    assert!(
        entry
            .text
            .contains(" ms, accounted by kind of message, wl_surface.set_opaque_region took "),
        "{}",
        entry.text
    );
    pid
}

/// A client past the objects the compositor keeps for one is told
/// `wl_display.no_memory` and disconnected, said in its entry, read by
/// root through `port` with `root`'s key: `wl_display`, the registry, the
/// compositor, a surface and the regions, the bound filled a batch at a
/// time, each answered before the next and the client at its own pace
/// ([`Hostile::paced`]), so that no dispatch comes near the deadline and
/// the client is not taken for one that hogs the compositor; messages
/// enough after it for a count, each of which makes nothing, the client
/// kept at the bound; then one region more, told at the batch it is
/// counted in, and said held one past the bound. Its process.
fn a_client_past_its_objects_is_ended(
    machine: &Machine,
    (port, root): (u16, &Path),
    key: &Path,
    at: &Path,
) -> u32 {
    let said = at.join("objects.said");
    let began = Instant::now();
    let mut client = Hostile::connected(port, key, &said);
    let pid = client.pid;
    // Each request of the case is twelve bytes: a batch is as many as one
    // write carries whole with its sync.
    let batch = (WHOLE - wire::sync(0).len()) / wire::message(3, 1, &[0]).len();
    client.write(&wire::message(3, 0, &[4]));
    // The regions, a batch's callback on the id after its last region, free
    // again once answered.
    let regions = u32::try_from(quota::OBJECTS - 4).expect("ids");
    let ids: Vec<u32> = (5..5 + regions).collect();
    for chunk in ids.chunks(batch) {
        let made: Vec<u8> = chunk
            .iter()
            .flat_map(|id| wire::message(3, 1, &[*id]))
            .collect();
        let callback = chunk.last().expect("a region") + 1;
        assert_eq!(client.paced(&made, callback), Answer::Answered);
    }
    // Messages enough that the client is counted again, each of which
    // makes nothing: `wl_surface.set_buffer_scale`. Kept at the bound.
    let next = 5 + regions;
    let scale = wire::message(4, 8, &[1]);
    let counted: Vec<u8> = scale.repeat(batch);
    let batches = clients::RECOUNT.div_ceil(batch);
    for _ in 0..batches {
        assert_eq!(client.paced(&counted, next), Answer::Answered);
    }
    // One region more, on the id the callbacks had: past the bound, and
    // not counted yet ...
    assert_eq!(
        client.paced(&wire::message(3, 1, &[next]), next + 1),
        Answer::Answered
    );
    // ... until messages enough came since the last count: told at the
    // batch it is counted in, written whole, so that the client has
    // nothing more on its way. The compositor sends the batch's answer and
    // the error together, after the batch; where the answer reached the
    // test first, one sync more is answered only by a client still served.
    let mut told = (0..batches)
        .map(|_| client.paced(&counted, next + 1))
        .find(|answer| *answer != Answer::Answered);
    if told.is_none() {
        told = Some(client.batch(&[], next + 1)).filter(|answer| *answer != Answer::Answered);
    }
    assert!(
        told.is_some(),
        "the client held one object past the bound and was served on"
    );
    let entry = disconnected(machine, (port, root), (pid, client.deadline));
    assert_eq!(
        told,
        Some(Answer::Told(
            2,
            "the client holds more objects than the compositor keeps for one".to_owned()
        )),
        "the compositor said {:?}; the client's login said: {}",
        entry.text,
        std::fs::read_to_string(&said).unwrap_or_default()
    );
    assert_eq!(entry.field(&BOUND), ["objects"], "{entry:?}");
    assert!(
        entry.text.ends_with(&format!(
            "it held {} objects, past the {} a client may",
            quota::OBJECTS + 1,
            quota::OBJECTS
        )),
        "{}",
        entry.text
    );
    let mut round_trips = client.round_trips.clone();
    round_trips.sort_unstable();
    println!(
        "the objects' case: {} batches at the client's pace, their round trips {:?} to {:?}, \
         median {:?}; {:?} in all",
        round_trips.len(),
        round_trips.first().copied().unwrap_or_default(),
        round_trips.last().copied().unwrap_or_default(),
        round_trips
            .get(round_trips.len() / 2)
            .copied()
            .unwrap_or_default(),
        began.elapsed()
    );
    client.hang_up();
    pid
}

/// Waits, until the case's `deadline`, until the compositor said the
/// client of process `pid` was disconnected
/// ([`COMPOSITOR_CLIENT_DISCONNECTED`]), in an entry whose field
/// [`CLIENT_PID`] names it, read by root through `port` with `root`'s key
/// as the console grows by its lines: the entry.
fn disconnected(
    machine: &Machine,
    (port, root): (u16, &Path),
    (pid, deadline): (u32, Instant),
) -> CompositorEntry {
    let pid = pid.to_string();
    let of_it = |entry: &&CompositorEntry| entry.field(&CLIENT_PID) == [pid.as_str()];
    let entries = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_CLIENT_DISCONNECTED],
        deadline.saturating_duration_since(Instant::now()),
        |entries| entries.iter().any(|entry| of_it(&entry)),
    );
    let entry = entries.iter().find(of_it).cloned().unwrap_or_else(|| {
        panic!(
            "the compositor never said the client of process {pid} was disconnected:\n{}",
            compositor::Listing(&entries)
        )
    });
    println!("[{}] {entry:?}", entry.name());
    entry
}
