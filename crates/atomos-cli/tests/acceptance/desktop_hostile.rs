// SPDX-License-Identifier: Apache-2.0

//! A desktop machine's compositor under hostile clients (roadmap M12.1): a
//! client the test speaks to the person's session's compositor, as hostile
//! as the test makes it -- a flood of requests, more objects than a client
//! may hold, every case of the desktop-quality research's hostile-client
//! suite a client can send without descriptors (roadmap M22.158), and one
//! that reads nothing of the descriptors it is passed -- ended alone, the
//! session and its apps drawing on; and the shell drawing and taking input
//! beside an app that hoards descriptors in flight.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::{BufRead as _, Read as _, Write as _};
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
use super::desktop_overview::overview_open;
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
/// [`quota::DISPATCH_WINDOW`] that the compositor grants a client's holder,
/// an eighth. Where a loaded host keeps the machine's processors waiting,
/// the round trip grows with it, and the client waits the longer.
const IDLE_ROUND_TRIPS: u32 = 15;

impl Hostile {
    /// A client connected, its registry asked for as id 2, and the
    /// compositor's `wl_compositor` bound as id 3 once the registry
    /// announced it. What `socat` and SSH say goes to `said`, the login's
    /// process first, which `socat` becomes.
    pub(crate) fn connected(port: u16, key: &Path, said: &Path) -> Self {
        let turn = super::connection::admitted_by_its_firewall(port);
        let mut login = socat_logged_in(port, key, said, "socat -");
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
        // The compositor answered over it: it stands.
        drop(turn);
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
                reason = "test subject: the hostile client's own pace, the case's subject: idle for fifteen times the round trip the compositor answered a batch in, so that a client that only makes many objects keeps to a sixteenth of the compositor's time, half of what a client is granted"
            )]
            std::thread::sleep(round_trip * IDLE_ROUND_TRIPS);
        }
        answer
    }

    /// [`Hostile::batch`] of no requests but its sync: `None` where the
    /// sync was answered or the connection ended, or the `wl_display.error`
    /// the client was told.
    fn answered(&mut self, callback: u32) -> Option<(u32, String)> {
        match self.batch(&[], callback) {
            Answer::Told(code, message) => Some((code, message)),
            Answer::Answered | Answer::Ended => None,
        }
    }

    /// Gives a client that outlives one case, the suite's witness, the
    /// bound of the next: one bound a case, from the case's start.
    fn next_case(&mut self) {
        self.deadline = Instant::now() + Timeout::Scenario.duration();
    }

    /// Ends the login, and with it the client.
    pub(crate) fn hang_up(mut self) {
        drop(self.requests);
        let _killed = self.login.kill();
        let _ = self.login.wait();
    }
}

/// A login of `ada`'s whose process becomes `socat` with `socat`'s words
/// before its address, the session's Wayland socket: its input and output
/// piped, what it and SSH say written to `said`, its process first.
fn socat_logged_in(port: u16, key: &Path, said: &Path, socat: &str) -> std::process::Child {
    a_login_running(
        port,
        key,
        said,
        &format!(
            "echo \"process $$\" >&2; exec {socat} UNIX-CONNECT:{}",
            atomos_modules::desktop::SOCKET
        ),
    )
}

/// A login of `ada`'s running `command` in her shell, on a connection of
/// its own, whose turn in the firewall's limit its caller took first
/// ([`super::connection::admitted_by_its_firewall`]): its input and output
/// piped, what it and SSH say written to `said`.
fn a_login_running(port: u16, key: &Path, said: &Path, command: &str) -> std::process::Child {
    atomos_testkit::run::command("ssh")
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
            command,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::fs::File::create(said).expect("a file for what it says"))
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed")
}

/// `zwp_linux_dmabuf_v1.get_default_feedback`'s opcode.
const GET_DEFAULT_FEEDBACK: u16 = 2;

/// A client that reads nothing, asking for what the compositor tells with
/// a descriptor, is ended alone once more would wait for its reading than
/// may (rulebook R22.64, roadmap M22.728), its entry naming its process
/// and the bound, `held`, read by root through `port` with `root`'s key:
/// `socat -u` writes the test's requests into the session's socket and
/// never reads what the compositor sends there, and the client binds the
/// DMA-BUF global -- its name learnt by a client that reads -- and asks for
/// a message's worth of its feedback and more, each told with the format
/// table's descriptor. Its process.
fn a_client_that_reads_nothing_is_ended_for_what_waits(
    machine: &Machine,
    (port, root): (u16, &Path),
    key: &Path,
    at: &Path,
) -> u32 {
    let scout = Hostile::connected(port, key, &at.join("scout.said"));
    let events = wire::events(&scout.sent);
    let (name, _, _) = wire::globals(&events, 2)
        .into_iter()
        .find(|(_, interface, _)| interface == "zwp_linux_dmabuf_v1")
        .unwrap_or_else(|| panic!("no DMA-BUF global announced: {events:?}"));
    scout.hang_up();
    let said = at.join("unreading.said");
    let turn = super::connection::admitted_by_its_firewall(port);
    let mut login = socat_logged_in(port, key, &said, "socat -u -");
    let mut requests = login.stdin.take().expect("its input");
    let asked = atomos_syscall::net::UNREAD_DESCRIPTORS + clients::passing::HELD_PASSES + 1;
    let feedbacks: Vec<u8> = (4..)
        .take(asked)
        .flat_map(|id| wire::message(3, GET_DEFAULT_FEEDBACK, &[id]))
        .collect();
    requests
        .write_all(
            &[
                wire::get_registry(2),
                wire::bind(2, name, "zwp_linux_dmabuf_v1", 4, 3),
                feedbacks,
            ]
            .concat(),
        )
        .expect("the requests written");
    let held = |entry: &&CompositorEntry| entry.field(&BOUND) == ["held"];
    let entries = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_CLIENT_DISCONNECTED],
        Timeout::Boot.duration(),
        |entries| entries.iter().any(|entry| held(&entry)),
    );
    let entry = entries.iter().find(held).cloned().unwrap_or_else(|| {
        panic!(
            "the compositor never ended a client for what waited for its reading:\n{}",
            compositor::Listing(&entries)
        )
    });
    // The compositor ended its client: the connection stood.
    drop(turn);
    println!("[{}] {entry:?}", entry.name());
    // Said before `socat` started, which the compositor ended since.
    let login_said = std::fs::read_to_string(&said).unwrap_or_default();
    let pid: u32 = login_said
        .lines()
        .find_map(|line| line.strip_prefix("process "))
        .and_then(|pid| pid.trim().parse().ok())
        .unwrap_or_else(|| panic!("the login said no process: {login_said}"));
    assert_eq!(entry.field(&CLIENT_PID), [pid.to_string()], "{entry:?}");
    drop(requests);
    let _killed = login.kill();
    let _ = login.wait();
    pid
}

/// An app's hoard of descriptors in flight (measurement 0497's case B),
/// in Perl -- `perl-base`, which the image keeps (decision 0064) -- with no
/// single quote, so that the login's shell hands it whole: a message's
/// worth of descriptors at a time, 253 of `/dev/null`, passed to a socket
/// of its own that it never reads, until the kernel refuses it more; then
/// how many it passed and the refusal's number, and the hoard held until
/// its input ends. `sendmsg(2)` is x86-64's system call 46, its
/// `struct msghdr` and `struct cmsghdr` packed as that machine lays them
/// out; `MSG_DONTWAIT` (64), so that a full socket would end the hoard,
/// said, instead of holding it.
const HOARDER: &str = r#"use strict; use warnings; use Socket; $| = 1;
socketpair(my $held, my $unread, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!\n";
my @open = map { open(my $file, "<", "/dev/null") or die "open: $!\n"; $file } 1 .. 253;
my $fds = pack("i*", map { fileno $_ } @open);
my $control = pack("QLL", 16 + length($fds), SOL_SOCKET, 1) . $fds;
$control .= "\0" x ((8 - length($control) % 8) % 8);
my $byte = "x";
my $iov = pack("pQ", $byte, 1);
my $message = pack("QLx4pQpQLx4", 0, 0, $iov, 1, $control, length($control), 0);
my $in_flight = 0;
$in_flight += 253 while syscall(46, fileno($held), $message, 64) == 1;
my $refused = $! + 0;
print "in flight $in_flight, refused with errno $refused\n";
my $ended = <STDIN>;
"#;

/// `ETOOMANYREFS`'s number on Linux: the kernel's refusal of a sender
/// once its user holds more in flight than the sender's soft limit of open
/// files.
const TOO_MANY_REFERENCES: i32 = 109;

/// A login of `ada`'s that hoards as an app may ([`HOARDER`]), at an app's
/// limit of open files -- its unit's hard limit, to which an app may raise
/// its soft one as Chromium does (rulebook R22.64) -- until the kernel
/// refuses it more: from then on the person's programs hold at least
/// that limit's worth in flight, until the login's input is closed. What
/// it and SSH say goes to `hoarder.log` in `at`.
fn an_app_hoarding(port: u16, key: &Path, at: &Path) -> std::process::Child {
    let said = at.join("hoarder.log");
    let turn = super::connection::admitted_by_its_firewall(port);
    let mut login = a_login_running(
        port,
        key,
        &said,
        &format!(
            "ulimit -n {} && exec perl -e '{HOARDER}'",
            atomos_modules::systemd::person::APP_FILES
        ),
    );
    let mut line = String::new();
    let read =
        std::io::BufReader::new(login.stdout.take().expect("its output")).read_line(&mut line);
    // It answered over the connection, or the connection ended.
    drop(turn);
    let hoarded = line
        .trim()
        .strip_prefix("in flight ")
        .and_then(|rest| rest.split_once(", refused with errno "))
        .and_then(|(held, refused)| {
            Some((held.parse::<u32>().ok()?, refused.parse::<i32>().ok()?))
        });
    let Some((held, TOO_MANY_REFERENCES)) = hoarded else {
        panic!(
            "the hoarder was not refused for its hoard: it said {line:?} ({read:?}); the login \
             said: {}",
            std::fs::read_to_string(&said).unwrap_or_default()
        );
    };
    println!("an app hoarding: {held} descriptors in flight, then refused");
    login
}

/// Ends the hoard: the hoarder's input closed, it ends, and every
/// descriptor it held in flight is let go with its socket.
fn hoard_let_go(mut login: std::process::Child) {
    drop(login.stdin.take());
    let ended = atomos_testkit::run::ended(&login, Timeout::Answer);
    let status = login.wait();
    assert!(
        matches!(ended, Ok(true)),
        "the hoarder did not end once its input did: {ended:?}, {status:?}"
    );
}

/// Hostile clients of the compositor on the machine, each ended alone
/// (roadmap M22.8): the program says first it was built to unwind -- the
/// `release-compositor` profile the release builds it with -- and what of
/// the processor time its clients are charged; a client that floods it
/// with requests, then one that holds more objects than it keeps for one,
/// then one that reads nothing of the descriptors it is passed (rulebook
/// R22.64), are disconnected, each entry naming the client's process and
/// the bound it passed, and those three are the only clients ended -- the
/// second,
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
    let said = |messages: &[&atomos_catalogue::Entry]| {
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
    let unreading =
        a_client_that_reads_nothing_is_ended_for_what_waits(machine, (port, &root), key, at);
    let disconnected = said(&[&COMPOSITOR_CLIENT_DISCONNECTED]);
    let mut expected: Vec<_> = refused
        .into_iter()
        .map(|pid| (Some(pid), Bound::Protocol))
        .collect();
    expected.extend([
        (Some(flood), Bound::Processor),
        (Some(objects), Bound::Objects),
        (Some(unreading), Bound::Descriptors),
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

/// The shell draws on and takes input beside an app that holds all it may
/// in flight (rulebook R22.64, roadmap M22.728): while a login of `ada`'s
/// hoards as an app may until the kernel refuses it more
/// ([`an_app_hoarding`]), Super opens the overview and Esc leaves it, each
/// seen on the screen; then the hoard is let go. Last in the session's
/// work, after every measurement of its memory, which an overview drawn
/// before would change.
pub(crate) fn the_shell_draws_beside_a_hoarding_app(
    machine: &Machine,
    port: u16,
    key: &Path,
    at: &Path,
) {
    let hoarding = an_app_hoarding(port, key, at);
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _open = first_screen_that(
        machine,
        "the overview opened beside a hoarding app",
        overview_open,
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _left = first_screen_that(
        machine,
        "the overview left beside a hoarding app",
        |picture| !overview_open(picture),
    );
    hoard_let_go(hoarding);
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
    /// The descriptors passed it unread, or what waited for its reading.
    Descriptors,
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
                ["unread" | "held"] => Bound::Descriptors,
                _ => Bound::Other,
            };
            (pid, bound)
        })
        .collect()
}

/// A client that floods the compositor is disconnected, said in its entry
/// with its process, read by root through `port` with `root`'s key: a
/// surface, and a region of a thousand rectangles set as its opaque region
/// without end, as fast as its login carries the requests. It is ended by
/// its holder's window: read once a dispatch and served in turns, its
/// dispatches use more of the compositor's processor time within the window
/// than a holder may. The client's writes end where the compositor ended
/// the connection, within the case's one bound. Its process.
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
    // Its entry, of the bound of its holder's window -- the process's,
    // read once a dispatch and served in turns until then -- names the
    // kind of request its time went to most: the one it sends without end.
    let entry = disconnected(machine, (port, root), (pid, deadline));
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
/// root through `port` with `root`'s key: `wl_display`, the registry, the
/// compositor, a surface and the regions, the bound filled a batch at a
/// time, each answered before the next and the client at its own pace
/// ([`Hostile::paced`]), so that its holder's window never comes near the
/// budget and the client is not taken for one that hogs the compositor;
/// messages enough after it for a count, each of which makes nothing, the
/// client kept at the bound; then one region more, told at the batch it is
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
        witness.next_case();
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
                let (pid, deadline) = (client.pid, client.deadline);
                client.hang_up();
                let entry = disconnected(machine, (port, root), (pid, deadline));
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
