// SPDX-License-Identifier: Apache-2.0

//! The program `atomos-firewall` whole, started as systemd starts it -- its
//! listening socket and, after a restart, the owner's socket it kept,
//! handed as `LISTEN_FDS` names them; `NOTIFY_SOCKET` a socket of the
//! test's own standing for systemd's --, in a user and a network namespace
//! of the test binary's own: the table taken and the owner's socket handed
//! to the store; a caller refused by its user as the kernel names it; a
//! table no one declared said; a stop and a restart on the kept socket
//! with the table owned throughout; a table another socket adopted said
//! with its port.
//!
//! The program needs `CAP_NET_ADMIN` over the namespace, as its unit gives
//! it over the machine's: a program executed by any user but root is given
//! none of a namespace's capabilities but those ambient in its starter. So
//! each test runs the binary again, told the test alone, by `unshare
//! --map-current-user --keep-caps --net`, which makes the namespaces and
//! hands every capability of them across its `exec` as an ambient one --
//! to the test, and on to every program the test starts -- as
//! `atomos_testkit::network_namespace::isolated` does for a test that
//! gives them up.

use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Instant;

use atomos_firewall_interface::call::{self, Change, Element};
use atomos_firewall_interface::file::{NAME, Writers, Written};
use atomos_netlink::nftables::batch::Ownership;
use atomos_ruleset::rules::{Key, Ruleset, Set, Table};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;

use kernel::{commit_on, held, port_of, socket, table};

#[path = "common/kernel.rs"]
mod kernel;

/// Set where the binary runs one test inside the namespaces made for it.
const INSIDE: &str = "ATOMOS_FIREWALL_TEST_INSIDE";

/// Each test, by its name.
const TESTS: &[(&str, fn())] = &[
    (
        "the_owner_serves_keeps_its_socket_and_holds_the_table_across_a_restart",
        the_owner_serves_keeps_its_socket_and_holds_the_table_across_a_restart,
    ),
    (
        "a_table_another_socket_adopted_ends_the_owner_said_with_its_port",
        a_table_another_socket_adopted_ends_the_owner_said_with_its_port,
    ),
    (
        "an_owner_with_no_store_says_its_table_an_orphan_once_it_stops",
        an_owner_with_no_store_says_its_table_an_orphan_once_it_stops,
    ),
    (
        "an_argument_the_program_does_not_take_is_refused",
        an_argument_the_program_does_not_take_is_refused,
    ),
];

fn main() -> ExitCode {
    let inside = std::env::var_os(INSIDE).is_some();
    atomos_test_harness::main(Threads::Asked, |_| {
        TESTS
            .iter()
            .map(|&(name, body)| {
                Trial::test(name, move || {
                    if inside {
                        body();
                    } else {
                        in_namespaces_of_its_own(name);
                    }
                    Ok(())
                })
            })
            .collect()
    })
}

/// The test `name` run by the binary again in a user and a network
/// namespace of its own, with their capabilities ambient: it passed where
/// the binary ended 0 and said that one test ran and passed; its whole
/// output is said where not.
fn in_namespaces_of_its_own(name: &str) {
    let ran = Run::new("unshare")
        .args(["--map-current-user", "--keep-caps", "--net"])
        .args([std::env::current_exe().expect("the test's own binary")])
        .args(["--exact", name, "--test-threads=1"])
        .env(INSIDE, "1")
        .stderr_to_stdout()
        .timeout(Timeout::Scenario)
        .output()
        .expect("unshare runs the test's binary");
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success() && said.contains("test result: ok. 1 passed;"),
        "{name}, in namespaces of its own, {}:\n{said}",
        ran.status
    );
}

/// The program as the test's build made it.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-firewall");

/// The account of the test's user, as passwd(5) names it: the name the
/// program resolves to the user `SO_PEERCRED` says.
fn own_account() -> String {
    let user = atomos_syscall::process::geteuid().as_raw();
    let passwd = std::fs::read_to_string("/etc/passwd").expect("the machine's accounts");
    atomos_accounts::passwd::entries(&passwd)
        .find(|entry| entry.uid == user)
        .map(|entry| entry.name.to_owned())
        .expect("an account of the test's user")
}

/// The declaration of the table `name`: `steer`, which the test's own
/// account writes, and `admin`, which nobody does.
fn written(name: &str) -> String {
    let set = |name: &str| {
        let mut set = Set::new(name, Key::Ipv4);
        set.size = Some(8);
        set
    };
    Written {
        ruleset: Ruleset {
            tables: vec![Table {
                name: name.to_owned(),
                line: 0,
                sets: vec![set("steer"), set("admin")],
                limits: Vec::new(),
                counters: Vec::new(),
                timeouts: Vec::new(),
                chains: Vec::new(),
            }],
        },
        writers: vec![Writers {
            set: "steer".to_owned(),
            accounts: vec![own_account()],
        }],
    }
    .json()
}

/// The places a run of the program needs: its configuration directory
/// with the declaration, its socket's directory, systemd's socket, and
/// the credentials' directory where systemd hands the connection table's
/// size.
struct Places {
    configuration: tempfile::TempDir,
    run: atomos_testkit::shallow::Directory,
    systemd: UnixDatagram,
    credentials: Option<tempfile::TempDir>,
}

impl Places {
    /// The places of the table `name`'s owner.
    fn of(name: &str) -> Self {
        let configuration = tempfile::tempdir().expect("a directory");
        std::fs::write(configuration.path().join(NAME), written(name)).expect("written");
        // Shallow (§5d rule 31): both sockets are bound by their paths.
        let run = atomos_testkit::shallow::directory("firewall").expect("a directory");
        let systemd = UnixDatagram::bind(run.path().join("notify")).expect("systemd's socket");
        systemd.set_nonblocking(true).expect("not waiting");
        Self {
            configuration,
            run,
            systemd,
            credentials: None,
        }
    }

    /// The socket of de.ts13.atomos.Firewall.
    fn varlink(&self) -> PathBuf {
        self.run.path().join("de.ts13.atomos.Firewall")
    }

    /// What the program told systemd since the last look, each datagram's
    /// text with the descriptors beside it, waiting until `state` was told
    /// or the start's time is out.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn told_until(&self, state: &str) -> Vec<(String, Vec<OwnedFd>)> {
        let deadline = Instant::now() + Timeout::Start.duration();
        let mut told = Vec::new();
        let mut buffer = [0; 256];
        while !told
            .iter()
            .any(|(text, _): &(String, _)| text.contains(state))
        {
            let mut watched = [PollFd::new(&self.systemd, PollFlags::IN)];
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "{state} not told: {told:?}");
            atomos_syscall::event::poll(&mut watched, Some(&Timespec::from(left))).expect("waited");
            if let Ok(received) =
                atomos_syscall::net::recvmsg(&self.systemd, &mut buffer, RecvFlags::empty())
            {
                told.push((
                    String::from_utf8_lossy(&buffer[..received.length]).into_owned(),
                    received.descriptors,
                ));
            }
        }
        told
    }
}

/// A run of the program: the process, and its journal's lines as they
/// come.
struct Running {
    child: Child,
    lines: Receiver<String>,
    said: String,
}

impl Running {
    /// The program started as systemd starts it on `places`: `listening`
    /// at 3, named `varlink`, and `kept`, where systemd kept the owner's
    /// socket, at 4, named `netlink`.
    fn started(places: &Places, listening: &UnixListener, kept: Option<&OwnedFd>) -> Self {
        Self::started_with(places, listening, kept, true)
    }

    /// As [`Running::started`], with `NOTIFY_SOCKET` set where `store`,
    /// and with no systemd to tell where not.
    fn started_with(
        places: &Places,
        listening: &UnixListener,
        kept: Option<&OwnedFd>,
        store: bool,
    ) -> Self {
        let listening = OwnedFd::from(listening.try_clone().expect("a descriptor"));
        let (handing, names) = match kept {
            Some(_) => (
                "exec 3<&0 4<&1 0</dev/null 1>/dev/null; LISTEN_FDS=2",
                "varlink:netlink",
            ),
            None => ("exec 3<&0 0</dev/null; LISTEN_FDS=1", "varlink"),
        };
        let mut command = atomos_testkit::run::command("/bin/sh");
        command
            .arg("-c")
            .arg(format!(
                "{handing}; LISTEN_PID=$$; LISTEN_FDNAMES={names}; \
                 export LISTEN_PID LISTEN_FDS LISTEN_FDNAMES; exec \"$0\""
            ))
            .arg(PROGRAM)
            .env("CONFIGURATION_DIRECTORY", places.configuration.path())
            .env_remove("NOTIFY_SOCKET")
            .env_remove("JOURNAL_STREAM")
            .stdin(Stdio::from(listening))
            .stderr(Stdio::piped());
        if store {
            command.env("NOTIFY_SOCKET", places.run.path().join("notify"));
        }
        match &places.credentials {
            Some(credentials) => command.env("CREDENTIALS_DIRECTORY", credentials.path()),
            None => command.env_remove("CREDENTIALS_DIRECTORY"),
        };
        if let Some(kept) = kept {
            command.stdout(Stdio::from(kept.try_clone().expect("a descriptor")));
        }
        let mut child = command.spawn().expect("the program started");
        let stderr = child.stderr.take().expect("its lines");
        let (sending, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if sending.send(line).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            lines,
            said: String::new(),
        }
    }

    /// Its lines until one holds `text`, or the start's time is out.
    fn said_until(&mut self, text: &str) -> &str {
        let deadline = Instant::now() + Timeout::Start.duration();
        while !self.said.contains(text) {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.said.push_str(&line);
                    self.said.push('\n');
                }
                Err(why) => panic!("{text:?} not said ({why}): {}", self.said),
            }
        }
        &self.said
    }

    /// The program stopped as systemd stops it: its exit status.
    fn stopped(mut self) -> (Option<i32>, String) {
        let pid = Pid::from_raw(i32::try_from(self.child.id()).expect("a pid")).expect("a pid");
        kill_process(pid, Signal::TERM).expect("stopped");
        assert!(
            atomos_testkit::run::ended(&self.child, Timeout::Answer).expect("its end waited for"),
            "{}",
            self.said
        );
        let status = self.child.wait().expect("its status").code();
        while let Ok(line) = self.lines.recv_timeout(Timeout::Answer.duration()) {
            self.said.push_str(&line);
            self.said.push('\n');
        }
        (status, self.said)
    }
}

/// A call of the service interface's `GetInfo`, framed.
const GET_INFO: &[u8] = b"{\"method\":\"org.varlink.service.GetInfo\"}\0";

/// `calls`, framed, sent whole on a connection of the owner before
/// anything is read -- so that the answers may outrun what the owner
/// queues, and it stops reading -- and what came back read until `answers`
/// answers came or the owner ended the connection; each wait bounded by
/// the answer's time.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn exchanged(places: &Places, calls: &[u8], answers: usize) -> Vec<u8> {
    let mut stream = UnixStream::connect(places.varlink()).expect("connected");
    stream.set_nonblocking(true).expect("not waiting");
    let deadline = Instant::now() + Timeout::Answer.duration();
    let waited = |stream: &UnixStream, flags: PollFlags| {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "the owner did not take its calls or answer in time"
        );
        atomos_syscall::event::poll(
            &mut [PollFd::new(stream, flags)],
            Some(&Timespec::from(left)),
        )
        .expect("waited");
    };
    let mut sent = 0;
    while sent < calls.len() {
        waited(&stream, PollFlags::OUT);
        match stream.write(&calls[sent..]) {
            Ok(size) => sent += size,
            Err(error) => assert_eq!(
                error.kind(),
                ErrorKind::WouldBlock,
                "{}",
                atomos_error::said(&error)
            ),
        }
    }
    let mut read = Vec::new();
    let mut buffer = vec![0; 64 * 1024];
    while answers_in(&read) < answers {
        waited(&stream, PollFlags::IN);
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => read.extend_from_slice(&buffer[..size]),
            Err(error) => assert_eq!(
                error.kind(),
                ErrorKind::WouldBlock,
                "{}",
                atomos_error::said(&error)
            ),
        }
    }
    read
}

/// How many answers `read` holds whole: each ends in a zero byte.
fn answers_in(read: &[u8]) -> usize {
    read.split_inclusive(|&byte| byte == 0)
        .filter(|answer| answer.ends_with(&[0]))
        .count()
}

/// The call that asks for 192.0.2.7 in `set`.
fn asked_in(set: &str) -> atomos_varlink::message::Call {
    call::call(&Change {
        set: set.to_owned(),
        add: vec![Element {
            values: vec!["192.0.2.7".to_owned()],
            timeout: None,
        }],
        remove: Vec::new(),
    })
}

/// Verifies: REQ-FIREWALL-155, REQ-FIREWALL-156, REQ-FIREWALL-157.
/// Technique: scenario, state-transition. Oracle: specification, decision
/// 0450 points 1 and 4, the coordinator's ruling on the interdiff
/// review's decision 1 (a user's refusals said at powers of two) and `sd_notify(3)`'s store (`FDSTORE=1`, `FDNAME=`,
/// `FDPOLL=0`).
/// Started with its socket alone, the owner hands a new socket to the
/// store, takes the table on it and says so, and tells systemd it is
/// ready; a call of its socket is answered by its caller's user as the
/// kernel names it -- the test's change of `steer`, which its account
/// writes, is held, and each of `admin`, which it does not, refused, said
/// at its user's first, second and fourth refusal; a table another
/// program makes is said as drift. Stopped, the table stays
/// owned by the kept socket's port; started again on it, the owner takes
/// the table on the same port and hands nothing to the store; the table
/// is owned by that port at the look between the two runs and after.
fn the_owner_serves_keeps_its_socket_and_holds_the_table_across_a_restart() {
    let places = Places::of("served");
    let listening = UnixListener::bind(places.varlink()).expect("listening");
    let mut first = Running::started(&places, &listening, None);
    let told = places.told_until("READY=1");
    let mut kept = told
        .into_iter()
        .filter(|(text, _)| text == "FDSTORE=1\nFDNAME=netlink\nFDPOLL=0")
        .flat_map(|(_, descriptors)| descriptors)
        .collect::<Vec<_>>();
    assert_eq!(kept.len(), 1, "one socket handed to the store");
    let kept = kept.remove(0);
    let port = port_of(&kept);
    first.said_until(&format!(
        "[firewall-taken] table inet \"served\" taken on the socket of port {port}, a new one"
    ));
    first.said_until(
        "with the SYN proxy's thresholds of the least connection table, as the unit handed no \
         size of the table in force",
    );
    let taken = held("served").expect("the table");
    assert!(taken.owned && taken.persist, "{taken:?}");
    assert_eq!(taken.owner, Some(port));
    each_caller_is_answered_by_its_user(&places, &mut first);
    varlink_s_own_calls_are_answered_and_bounded(&places, &mut first);
    let stray = socket();
    commit_on(&stray, |batch| {
        batch
            .table(&table("stray"), Ownership::Shared)
            .expect("written");
    })
    .expect("committed");
    first.said_until(
        "[firewall-drift] table inet \"stray\" is there and the build does not declare it",
    );
    let (status, said) = first.stopped();
    assert_eq!(status, Some(0), "{said}");
    assert!(
        said.contains(
            "[firewall-stopping] stopping, as SIGTERM asked: the owner's socket was handed to \
             systemd's store under netlink"
        ),
        "{said}"
    );
    places.told_until("STOPPING=1");
    // Between the two: owned by the kept socket, never an orphan.
    assert_eq!(held("served").and_then(|table| table.owner), Some(port));
    let mut again = Running::started(&places, &listening, Some(&kept));
    let told = places.told_until("READY=1");
    assert!(
        told.iter().all(|(text, _)| !text.contains("FDSTORE")),
        "{told:?}"
    );
    again.said_until(&format!(
        "[firewall-taken] table inet \"served\" taken on the socket of port {port}, which systemd \
         kept across the owner's restart: the table was owned throughout"
    ));
    assert_eq!(held("served").and_then(|table| table.owner), Some(port));
    let (status, said) = again.stopped();
    assert_eq!(status, Some(0), "{said}");
    // The breaker: with no socket kept, the table is an orphan.
    let named = socket_named(&kept);
    drop(kept);
    let orphan = held("served").expect("persistent");
    assert_ne!(
        orphan.owner,
        Some(port),
        "{orphan:?}, its socket held by: {:?}",
        holders(&named)
    );
}

/// The owner `running` on `places` answers each caller by its user as the
/// kernel names it: the test's user writes `steer`, and its change is
/// held; it writes no `admin`, and each change of it is refused -- over a
/// connection of its own each time, as a caller that connects again does
/// -- said at the user's first, second and fourth refusal with the count,
/// and not at the third.
fn each_caller_is_answered_by_its_user(places: &Places, running: &mut Running) {
    let user = atomos_syscall::process::geteuid().as_raw();
    let asked = |set: &str| {
        Client::connect(&places.varlink(), 64 * 1024, Timeout::Answer.duration())
            .expect("connected to the owner")
            .call(&asked_in(set), Vec::new(), Timeout::Answer.duration())
            .expect("answered")
            .reply
            .error
    };
    assert_eq!(asked("steer"), None);
    running.said_until(&format!(
        "[firewall-change-held] set \"steer\" holds the change uid {user} asked: 1 added, 0 \
         taken away"
    ));
    for _ in 0..4 {
        assert_eq!(
            asked("admin").as_deref(),
            Some("org.varlink.service.PermissionDenied")
        );
    }
    let refused = |count: u64| {
        format!(
            "[firewall-change-refused] a change asked by uid {user} was refused: uid {user} \
             writes no set the build declares, or not set \"admin\"; refusals of uid {user} so \
             far: {count}, said at the first, second, fourth and on"
        )
    };
    let said = running.said_until(&refused(4));
    assert!(
        said.contains(&refused(1)) && said.contains(&refused(2)),
        "{said}"
    );
    assert!(!said.contains(&refused(3)), "{said}");
}

/// The owner `running` on `places` answers calls of the service interface:
/// one with no answer asked is not answered; thousands sent at once, whose
/// answers outrun what the connection queues, are all answered once read;
/// a connection that sends a reply is ended, said.
fn varlink_s_own_calls_are_answered_and_bounded(places: &Places, running: &mut Running) {
    let user = atomos_syscall::process::geteuid().as_raw();
    let answered = exchanged(
        places,
        &[
            b"{\"method\":\"org.varlink.service.GetInterfaceDescription\",\"parameters\":\
              {\"interface\":\"org.varlink.service\"},\"oneway\":true}\0"
                .as_slice(),
            GET_INFO,
        ]
        .concat(),
        1,
    );
    let answered = String::from_utf8_lossy(&answered);
    assert!(
        answered.contains("\"vendor\"")
            && !answered.contains("description")
            && !answered.contains("error"),
        "{answered}"
    );
    let answered = exchanged(places, &GET_INFO.repeat(3000), 3000);
    assert_eq!(answers_in(&answered), 3000);
    assert_eq!(exchanged(places, b"{\"parameters\":{}}\0", 1), b"");
    running.said_until(&format!(
        "[firewall-connection-ended] a connection of uid {user} was ended: it sent a reply where \
         calls are answered"
    ));
}

/// What `/proc` names `socket` as: `socket:[` and its inode `]`.
fn socket_named(socket: &impl std::os::fd::AsRawFd) -> PathBuf {
    std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).expect("its name")
}

/// Each process and its descriptor that holds the socket `named`.
fn holders(named: &PathBuf) -> Vec<String> {
    let mut held = Vec::new();
    for process in std::fs::read_dir("/proc").expect("the processes").flatten() {
        let Ok(descriptors) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            if std::fs::read_link(descriptor.path()).is_ok_and(|target| &target == named) {
                let command = std::fs::read_to_string(process.path().join("cmdline"))
                    .unwrap_or_default()
                    .replace('\0', " ");
                held.push(format!("{} ({command})", descriptor.path().display()));
            }
        }
    }
    held
}

/// Verifies: REQ-FIREWALL-155, REQ-FIREWALL-231. Technique:
/// fault-injection, state-transition. Oracle: specification, decision 0450
/// point 1 (the owner's start refuses a table adopted by another port,
/// naming it).
/// A table another socket owns ends the owner's start, said with that
/// socket's port, its status 1 -- its new socket handed to the store
/// first. Once the adopter is gone the table is an orphan, and the next
/// start on the kept socket adopts it, said as a table its socket did not
/// own throughout.
fn a_table_another_socket_adopted_ends_the_owner_said_with_its_port() {
    let places = Places::of("adopted");
    let listening = UnixListener::bind(places.varlink()).expect("listening");
    let other = socket();
    commit_on(&other, |batch| {
        batch
            .table(&table("adopted"), Ownership::OwnedPersistent)
            .expect("written");
    })
    .expect("committed");
    let mut running = Running::started(&places, &listening, None);
    running.said_until("[firewall-not-serving]");
    let status = running.child.wait().expect("its status").code();
    let said = running.said_until(&format!(
        "the table is owned by the socket of port {}",
        port_of(&other)
    ));
    assert_eq!(status, Some(1), "{said}");
    assert!(
        said.contains("[firewall-not-serving] the table could not be taken"),
        "{said}"
    );
    let mut kept = places
        .told_until("FDSTORE=1")
        .into_iter()
        .flat_map(|(_, descriptors)| descriptors)
        .collect::<Vec<_>>();
    assert_eq!(kept.len(), 1, "one socket handed to the store");
    let kept = kept.remove(0);
    drop(other);
    assert_eq!(
        held("adopted").and_then(|table| table.owner),
        None,
        "an orphan"
    );
    let mut again = Running::started(&places, &listening, Some(&kept));
    places.told_until("READY=1");
    again.said_until(&format!(
        "[firewall-taken] table inet \"adopted\" taken on the socket of port {}, which systemd \
         kept across the owner's restart, but which did not own the table",
        port_of(&kept)
    ));
    assert_eq!(
        held("adopted").and_then(|table| table.owner),
        Some(port_of(&kept))
    );
    let (status, said) = again.stopped();
    assert_eq!(status, Some(0), "{said}");
}

/// Verifies: REQ-FIREWALL-155. Technique: fault-injection. Oracle:
/// specification, decision 0450 point 1 (the window the store closes).
/// With no store of systemd's to hand its socket to, the owner says its
/// socket is not kept and serves -- its ruleset loaded for the connection
/// table's size the unit handed --; stopped, it says the table is an
/// orphan until the next start, and it is.
fn an_owner_with_no_store_says_its_table_an_orphan_once_it_stops() {
    let mut places = Places::of("unkept");
    let credentials = tempfile::tempdir().expect("a directory");
    std::fs::write(
        credentials
            .path()
            .join(atomos_firewall_interface::TABLE_SIZE),
        "1048576\n",
    )
    .expect("written");
    places.credentials = Some(credentials);
    let listening = UnixListener::bind(places.varlink()).expect("listening");
    let mut running = Running::started_with(&places, &listening, None, false);
    running.said_until(
        "[firewall-socket-not-kept] the owner's socket was not handed to systemd to keep",
    );
    let said = running.said_until("[firewall-taken] table inet \"unkept\" taken");
    assert!(
        said.lines()
            .any(|line| line.contains("[firewall-taken]") && line.ends_with(" sets --")),
        "{said}"
    );
    let taken = held("unkept").expect("the table");
    assert!(taken.owned && taken.persist, "{taken:?}");
    let (status, said) = running.stopped();
    assert_eq!(status, Some(0), "{said}");
    assert!(
        said.contains(
            "[firewall-stopping] stopping, as SIGTERM asked: no socket of the owner's was handed \
             to systemd's store, and the table is an orphan until the next start"
        ),
        "{said}"
    );
    assert_eq!(
        held("unkept").and_then(|table| table.owner),
        None,
        "an orphan"
    );
}

/// Verifies: REQ-FIREWALL-155. Technique: error guessing. Oracle:
/// specification (the program takes no argument but `--version`, and is
/// started by its socket unit).
/// `--version` is answered with the program's name; an argument the
/// program does not take ends it at once, status 2, and a start with no
/// socket handed ends it, status 1 -- each said as it is not serving,
/// before anything is taken.
fn an_argument_the_program_does_not_take_is_refused() {
    let run = |arguments: &[&str]| {
        let ran = Run::new(PROGRAM)
            .args(arguments)
            .env("CONFIGURATION_DIRECTORY", "/nonexistent")
            .env_remove("JOURNAL_STREAM")
            .env_remove("LISTEN_FDS")
            .env_remove("NOTIFY_SOCKET")
            .stderr_to_stdout()
            .timeout(Timeout::Answer)
            .output()
            .expect("the program ran");
        (
            ran.status.code(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
        )
    };
    let (status, said) = run(&["--version"]);
    assert_eq!(status, Some(0), "{said}");
    assert!(said.starts_with("atomos-firewall "), "{said}");
    let (status, said) = run(&["--serve"]);
    assert_eq!(status, Some(2), "{said}");
    assert!(
        said.contains(
            "[firewall-not-serving] it takes no argument but --version, and was given --serve"
        ),
        "{said}"
    );
    let (status, said) = run(&[]);
    assert_eq!(status, Some(1), "{said}");
    assert!(
        said.contains(
            "[firewall-not-serving] systemd handed no socket named varlink: the owner is started \
             by its socket unit"
        ),
        "{said}"
    );
}
