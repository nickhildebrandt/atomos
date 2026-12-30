// SPDX-License-Identifier: Apache-2.0

//! A desktop machine's compositor under hostile clients (roadmap M12.1): a
//! client the test speaks to the person's session's compositor, as hostile
//! as the test makes it -- a flood of requests, more objects than a client
//! may hold, and every case of the desktop-quality research's
//! hostile-client suite a client can send without descriptors (roadmap
//! M22.158) -- ended alone, the session and its apps drawing on.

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
    /// The globals the registry announced: each name, interface and
    /// version.
    globals: Vec<(u32, String, u32)>,
}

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
            globals: Vec::new(),
        };
        client.write(&[wire::get_registry(2), wire::sync(3)].concat());
        let heard = client.until("the registry's globals", |events| {
            events
                .iter()
                .any(|event| (event.object, event.opcode) == (wire::DISPLAY, 1))
        });
        client.globals = wire::globals(&heard, 2);
        let name = client.global("wl_compositor").unwrap_or_else(|| {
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

    /// The name of the global of `interface` the registry announced.
    fn global(&self, interface: &str) -> Option<u32> {
        self.globals
            .iter()
            .find(|(_, announced, _)| announced == interface)
            .map(|(name, _, _)| *name)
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
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the compositor's events for the hostile client, the reader thread's channel looked at every 100 ms; the event it should wait on instead: the channel's own recv_timeout, the reader's word as bytes arrive"
            )]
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
    // session's control group's stalls, and the processors' steal from
    // `/proc/stat`, which the baseline's `ProcSubset=pid` hides and the
    // unit's manager opens for the compositor before its walls stand
    // (REQ-COMPOSITOR-24).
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
        charged.field(&STEAL_FROM) == ["/proc/stat"] && stalls.len() == 1 && measured.is_some(),
        "the compositor charges {charged:?}"
    );
    // The cases of a single message first, the bounds that take the
    // compositor's time after them.
    let refused = the_suite_s_wire_cases_end_each_offender_alone(machine, (port, &root), key, at);
    let flood = a_flood_is_ended(machine, (port, &root), key, at);
    let objects = a_client_past_its_objects_is_ended(machine, (port, &root), key, at);
    let disconnected = said(&[&COMPOSITOR_CLIENT_DISCONNECTED]);
    let mut expected: Vec<_> = refused
        .into_iter()
        .map(|pid| (Some(pid), Bound::Protocol))
        .collect();
    expected.extend([
        (Some(flood), Bound::Processor),
        (Some(objects), Bound::Objects),
    ]);
    assert_eq!(
        ended(&disconnected),
        expected,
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
    /// The processor time its holder's dispatches used within the window.
    Processor,
    /// The objects one client may hold.
    Objects,
    /// The protocol: a request it forbids, or a client's bound past which
    /// the compositor keeps nothing more.
    Protocol,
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
                ["window"] => Bound::Processor,
                ["objects"] => Bound::Objects,
                ["protocol-error"] => Bound::Protocol,
                _ => Bound::Other,
            };
            (pid, bound)
        })
        .collect()
}

/// A client that floods the compositor is disconnected, said in its entry
/// with its process, read by root through `port` with `root`'s key: a surface, and a region of a thousand
/// rectangles set as its opaque region without end -- each request makes
/// the compositor copy the region, which costs it far more than writing the
/// request costs the client, so that its socket never runs empty. Its
/// process.
fn a_flood_is_ended(machine: &Machine, (port, root): (u16, &Path), key: &Path, at: &Path) -> u32 {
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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the flooding client's writer ended, its thread looked at every 100 ms; the event it should wait on instead: a channel the writer sends on as its write fails, received within the bound"
        )]
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        writer.join().expect("the writer"),
        std::io::ErrorKind::BrokenPipe
    );
    let _killed = login.kill();
    let _ = login.wait();
    // Its entry, of the bound of its holder's window -- the process's,
    // read once a dispatch and served in turns until then -- names the
    // kind of request its time went to most: the copy of the region it
    // asks for without end.
    let entry = disconnected(machine, (port, root), pid);
    assert_eq!(entry.field(&BOUND), ["window"], "{entry:?}");
    assert!(
        entry
            .text
            .contains(" ms accounted, wl_surface.set_opaque_region took "),
        "{}",
        entry.text
    );
    pid
}

/// A client past the objects the compositor keeps for one is told
/// `wl_display.no_memory` and disconnected, said in its entry, read by
/// root through `port` with `root`'s key:
/// `wl_display`, the registry, the compositor, a surface and the regions,
/// the bound filled a recount's worth at a time, each answered and a
/// quarter of the window apart, so that its holder's window never comes
/// near the budget and the client is not taken for one that hogs the
/// compositor;
/// then one region more. Its process.
fn a_client_past_its_objects_is_ended(
    machine: &Machine,
    (port, root): (u16, &Path),
    key: &Path,
    at: &Path,
) -> u32 {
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
            reason = "test subject: the hostile client's own pacing, the case's subject: a quarter of the dispatch window between its batches, so that its holder's window never comes near the budget"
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
    disconnected(machine, (port, root), pid);
    pid
}

/// What one case of the hostile-client suite comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comes {
    /// The client is told `wl_display.error` of this code and ended.
    Error(u32),
    /// The client is served on: its own round trip answered.
    Served,
    /// The client hangs up mid-message: ended alone, never said as
    /// refused.
    Alone,
    /// The client stalls inside a message: held alone while it stays, the
    /// witness answered meanwhile, and ended alone once it hangs up.
    Stalled,
}

/// The cases of the desktop-quality research's hostile-client suite
/// (stability §6.1, `wlabuse.py`) that need no descriptor -- a client
/// spoken to through SSH sends none --, each the bytes a client sends after
/// [`Hostile::connected`] (its registry 2, the compositor bound as 3), made
/// from the globals it was told; the id its next callback takes where what
/// it sent was served, so that a refusal that did not come is never
/// mistaken for one its callback brought; and what it comes to. The cases that send
/// descriptors are `atomos-wayland`'s in process: the pools' in
/// `tests/shm.rs`, the stray descriptors' in `tests/stray_descriptors.rs`;
/// the client that reads nothing and the many connections are
/// `tests/connections.rs`', where a client's reading and its process are
/// the test's own.
fn wire_cases(globals: &Hostile) -> Vec<(&'static str, Vec<u8>, u32, Comes)> {
    let named = |interface: &str| {
        globals
            .global(interface)
            .unwrap_or_else(|| panic!("{interface} was not announced"))
    };
    let header = |object: u32, opcode: u16, length: u32| {
        let mut bytes = object.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&((length << 16) | u32::from(opcode)).to_ne_bytes());
        bytes
    };
    let compositor = named("wl_compositor");
    let wm_base = named("xdg_wm_base");
    let data = named("wl_data_device_manager");
    // A request of no arguments, `wl_region.destroy`, in 9 bytes and 3 of
    // padding: whole by its length, which is no whole number of words.
    let mut unaligned = wire::bind(2, compositor, "wl_compositor", 4, 4);
    unaligned.extend(wire::message(4, 1, &[5]));
    unaligned.extend(header(5, 0, 9));
    unaligned.extend_from_slice(&[0; 3]);
    let mut stalled = header(1, 1, 4000);
    stalled.extend_from_slice(&[0; 100]);
    let mut unterminated = vec![compositor];
    unterminated.extend([4, u32::from_ne_bytes(*b"wl_c")]);
    unterminated.extend([4, 4]);
    let mut positioner = wire::bind(2, wm_base, "xdg_wm_base", 1, 4);
    positioner.extend(wire::message(4, 1, &[5]));
    positioner.extend(wire::message(5, 1, &[0, 0]));
    let mut mime = wire::bind(2, data, "wl_data_device_manager", 3, 4);
    mime.extend(wire::message(4, 0, &[5]));
    for offered in 0..=64 {
        mime.extend(wire::message(
            5,
            0,
            &wire::string(format!("text/x-hostile-{offered}").as_bytes()),
        ));
    }
    let mut titled = wire::bind(2, wm_base, "xdg_wm_base", 1, 4);
    titled.extend(wire::message(3, 0, &[5]));
    titled.extend(wire::message(4, 2, &[6, 5]));
    titled.extend(wire::message(6, 1, &[7]));
    let title = wire::message(7, 2, &wire::string(&[b'x'; 4000]));
    for _ in 0..200 {
        titled.extend(&title);
    }
    vec![
        ("bad-opcode", wire::message(1, 77, &[]), 4, Comes::Error(1)),
        (
            "unknown-object",
            wire::message(4242, 0, &[]),
            4,
            Comes::Error(0),
        ),
        ("size-below-header", header(1, 0, 4), 4, Comes::Error(1)),
        ("size-unaligned", unaligned, 6, Comes::Error(1)),
        (
            "truncated-then-close",
            wire::get_registry(4)[..6].to_vec(),
            4,
            Comes::Alone,
        ),
        ("partial-then-stall", stalled, 4, Comes::Stalled),
        ("new-id-reuse", wire::get_registry(2), 4, Comes::Error(1)),
        (
            "new-id-huge",
            wire::get_registry(0xfeff_ffff),
            4,
            Comes::Error(1),
        ),
        (
            "bind-bad-name",
            wire::bind(2, 0xffff, "wl_compositor", 1, 4),
            5,
            Comes::Error(0),
        ),
        (
            "bind-version-too-high",
            wire::bind(2, compositor, "wl_compositor", 999, 4),
            5,
            Comes::Error(0),
        ),
        (
            "bind-wrong-interface",
            wire::bind(2, compositor, "wl_output", 1, 4),
            5,
            Comes::Error(0),
        ),
        (
            "string-no-nul",
            wire::message(2, 0, &unterminated),
            5,
            Comes::Error(1),
        ),
        // xdg_positioner.invalid_input.
        ("positioner-zero-size", positioner, 6, Comes::Error(0)),
        // wl_display.no_memory: a source past the types it may offer.
        ("big-mime-list", mime, 6, Comes::Error(2)),
        // Each title past its bound cut, the window's served on.
        ("huge-title", titled, 8, Comes::Served),
    ]
}

/// Every case of [`wire_cases`] on a client of its own, read by root
/// through `port` with `root`'s key, while a witness client of the session
/// stays connected: each offender comes to what its case says -- told its
/// error and ended, said in the compositor's entry with its process and
/// the protocol as its bound; or served, or ended alone, and said not --,
/// and the witness's round trip is answered after every case. The
/// processes of the clients said refused, in order.
fn the_suite_s_wire_cases_end_each_offender_alone(
    machine: &Machine,
    (port, root): (u16, &Path),
    key: &Path,
    at: &Path,
) -> Vec<u32> {
    let mut witness = Hostile::connected(port, key, &at.join("witness.said"));
    let mut refused = Vec::new();
    // The witness's callbacks, each answered and its id the next free.
    for (callback, (case, sent, next, comes)) in (4..).zip(wire_cases(&witness)) {
        let mut client = Hostile::connected(port, key, &at.join(format!("{case}.said")));
        client.write(&sent);
        match comes {
            Comes::Error(code) => {
                let told = client.answered(next);
                assert_eq!(
                    told.as_ref().map(|(told, _)| *told),
                    Some(code),
                    "{case}: told {told:?}"
                );
                let pid = client.pid;
                client.hang_up();
                let entry = disconnected(machine, (port, root), pid);
                assert_eq!(entry.field(&BOUND), ["protocol-error"], "{case}: {entry:?}");
                refused.push(pid);
            }
            Comes::Served => {
                assert_eq!(client.answered(next), None, "{case}");
                client.hang_up();
            }
            Comes::Alone => client.hang_up(),
            Comes::Stalled => {
                // The witness answered while the offender stays inside its
                // message: no partial frame holds the compositor's loop.
                assert_eq!(
                    witness.answered(callback),
                    None,
                    "the witness beside {case}"
                );
                client.hang_up();
                continue;
            }
        }
        assert_eq!(witness.answered(callback), None, "the witness after {case}");
    }
    witness.hang_up();
    refused
}

/// Waits, within a boot's patience, until the compositor said the client
/// of process `pid` was disconnected ([`COMPOSITOR_CLIENT_DISCONNECTED`]),
/// in an entry whose field [`CLIENT_PID`] names it, read by root through
/// `port` with `root`'s key as the console grows by its lines: the entry.
fn disconnected(machine: &Machine, (port, root): (u16, &Path), pid: u32) -> CompositorEntry {
    let pid = pid.to_string();
    let of_it = |entry: &&CompositorEntry| entry.field(&CLIENT_PID) == [pid.as_str()];
    let entries = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_CLIENT_DISCONNECTED],
        Timeout::Boot.duration(),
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
