// SPDX-License-Identifier: Apache-2.0

//! What `atomos-scand` does run as a program: answers its command line as
//! its tree says, `--help` and `--version` among it; refuses
//! to start on anything but the Unix socket systemd hands it as its
//! standard input; tells systemd it is ready, answers on that socket --
//! waiting out, said, a kernel that refuses it a connection, its limit of
//! descriptors lowered from outside (`prlimit(2)`) -- and ends, said, once
//! the socket is shut down.

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::Instant;

use atomos_cryptography::tls::Uninterrupted;
use atomos_syscall::net::{AddressFamily, SocketType};
use atomos_syscall_process::limit::{Resource, Rlimit};
use atomos_syscall_process::process::Pid;
use atomos_testkit::said_lines;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_scand::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal said in the journal at error with the
/// usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-scand")),
            &atomos_scand::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error)
        ),
        Vec::<String>::new()
    );
}

#[test]
fn the_program_started_without_its_socket_says_so_and_ends() {
    // Its standard input a pipe, no socket.
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-scand"))
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-scand: systemd's socket is not there: Socket operation on non-socket (os error 88)\n"
    );
    // A socket of another family: a datagram socket of the internet, bound
    // to nothing.
    let other = atomos_syscall::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .expect("a socket");
    let out = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-scand"))
        .stdin(Stdio::from(other))
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-scand: systemd's socket is not there: it is no Unix socket\n"
    );
}

#[test]
fn the_program_serves_its_socket_until_it_is_shut_down() {
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: systemd's notification socket is named to the program by its
    // path, which has to fit an address.
    let directory =
        atomos_testkit::shallow::directory("scand").expect("a directory of the test's own");
    let notify = UnixDatagram::bind(directory.path().join("notify")).expect("a socket");
    let mut notify = Uninterrupted::new(notify, Timeout::Answer.duration());
    let path = directory.path().join("socket");
    let listener = UnixListener::bind(&path).expect("a socket");
    let ours = listener.try_clone().expect("a copy");
    let mut child = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-scand"))
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listener)))
        .env("NOTIFY_SOCKET", directory.path().join("notify"))
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let pid = child.id();
    let (lines, said) = mpsc::channel();
    let journal = BufReader::new(child.stderr.take().expect("its journal"));
    let mut child = Driven(Some(child));
    std::thread::spawn(move || {
        for line in journal.lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let mut ready = [0_u8; 64];
    let length = notify
        .received(|socket| socket.recv(&mut ready))
        .expect("told");
    assert_eq!(&ready[..length], b"READY=1");
    let mut client =
        Client::connect(&path, 64 * 1024, Timeout::Answer.duration()).expect("connected");
    let answer = client
        .call(
            &Call::new("org.varlink.service.GetInfo", atomos_json::Map::new()),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(answer.reply.parameters["product"], "atomos-scand");
    assert_eq!(answer.reply.parameters["vendor"], "atomos");
    assert_eq!(answer.reply.parameters["version"], atomos_version::STATED);
    assert_eq!(answer.reply.parameters["url"], "https://atomos.ts13.de");
    drop(client);
    // The first line the program says that `matches`, skipping others: a
    // run of failures is said at its 1st, 2nd, 4th... failure.
    let seen = |matches: &dyn Fn(&str) -> bool| {
        let until = Instant::now() + Timeout::Answer.duration();
        said_lines::first_matching(&said, matches, until).expect("a matching line in time")
    };

    // The connection's end is said once its place is free again.
    assert_eq!(
        seen(&|_| true),
        "<6>atomos-scand: a connection ended: the app closed it"
    );

    // No descriptor left for the next connection: the kernel refuses it,
    // and the service says so and waits it out.
    limited(pid, 1);
    let mut waiting =
        Client::connect(&path, 64 * 1024, Timeout::Answer.duration()).expect("connected");
    let line = seen(&|_| true);
    assert_eq!(
        line,
        "<3>atomos-scand: /run/atomos-scand/de.ts13.atomos.Scanner: a connection could not be accepted, 1 time(s) in a row: Too many open files (os error 24); asked again in 10 ms"
    );
    seen(&|line| line.contains("a connection could not be accepted, 4 time(s) in a row"));
    limited(pid, 1024);
    seen(&|line| {
        line.starts_with(
            "<6>atomos-scand: /run/atomos-scand/de.ts13.atomos.Scanner: accepting again, after ",
        )
    });
    // The connection that waited is answered.
    let answer = waiting
        .call(
            &Call::new("org.varlink.service.GetInfo", atomos_json::Map::new()),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(answer.reply.parameters["product"], "atomos-scand");
    drop(waiting);
    UnixStream::from(std::os::fd::OwnedFd::from(ours))
        .shutdown(std::net::Shutdown::Both)
        .expect("shut down");
    let line = seen(&|line| line.starts_with("<3>"));
    assert_eq!(line, "<3>atomos-scand: its socket was shut down");
    assert_eq!(
        child
            .ended(Timeout::Answer)
            .and_then(|status| status.code()),
        Some(1)
    );
}

/// The program `pid` limited to descriptors below `current`, at most the
/// limit it inherited.
fn limited(pid: u32, current: u64) {
    let inherited = atomos_syscall_process::limit::getrlimit(Resource::Nofile).expect("ours");
    atomos_syscall_process::limit::prlimit(
        Some(Pid::from_child(pid).expect("a child")),
        Resource::Nofile,
        Rlimit {
            current: Some(current),
            maximum: inherited.maximum,
        },
    )
    .expect("set");
}

/// The program started for the test to drive while it runs: its end waited
/// for within a bound, however the test ends -- killed where it has not
/// ended by then -- and reaped.
struct Driven(Option<std::process::Child>);

impl Driven {
    /// Its status, where it ended within `within`; none where it did not,
    /// and it is killed.
    fn ended(&mut self, within: Timeout) -> Option<std::process::ExitStatus> {
        let mut child = self.0.take()?;
        let ended = atomos_testkit::run::ended(&child, within).unwrap_or(false);
        let status = child.wait().ok();
        status.filter(|_| ended)
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        let _ = self.ended(Timeout::Answer);
    }
}
