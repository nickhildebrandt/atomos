// SPDX-License-Identifier: Apache-2.0

//! What `atomos-reflect` does run as a program: answers its command line
//! as its tree says -- the protocol and the table's path, `--help` and
//! `--version` --; refuses a table it cannot read or that does not
//! hold together, and a network whose socket it cannot open, each said;
//! tells systemd it is ready, and ends at SIGTERM, telling it so.
//!
//! No test here sends a datagram: the tables name a card no machine has,
//! or the loopback under an address it does not carry, so nothing reaches
//! a service of the machine the test runs on.

use std::io::Read as _;
use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::process::Stdio;

use atomos_cryptography::tls::Uninterrupted;
use atomos_interface_name::InterfaceName;
use atomos_journal::message::reflect::{REFLECTOR_CARD_ABSENT, REFLECTOR_NOT_STARTED};
use atomos_reflect::table::{Network, Table};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::orphanless;
use atomos_testkit::timeout::Timeout;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-reflect");

/// A table of `networks` and no pair, written as the build writes it.
fn table_file(directory: &std::path::Path, networks: Vec<Network>) -> std::path::PathBuf {
    let path = directory.join("table.json");
    let table = Table {
        search_port: 61_900,
        networks,
        pairs: Vec::new(),
    };
    std::fs::write(&path, table.json()).expect("written");
    path
}

fn absent() -> Network {
    Network {
        name: InterfaceName::new("atomosgone0"),
        address: Ipv4Addr::new(10, 9, 9, 1),
        prefix: 24,
        routers: Vec::new(),
    }
}

/// The head of each line of `said`, a program's standard error -- no
/// journal's stream: each entry's priority and its message's name, as
/// [`head`] writes one.
fn heads(said: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(said)
        .lines()
        .map(|line| {
            line.split_once("] ")
                .map_or(line, |(head, _)| head)
                .to_owned()
        })
        .collect()
}

/// The head of a line of `message` at the priority `level`, as [`heads`]
/// reads it.
fn head(level: u8, message: &atomos_catalogue::Entry) -> String {
    format!("<{level}>[{}", message.id)
}

fn run(arguments: &[&str]) -> std::process::Output {
    atomos_testkit::run::Run::new(PROGRAM)
        .args(arguments)
        .output()
        .expect("the program runs")
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_reflect::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal said in the journal at error with the
/// usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            std::path::Path::new(PROGRAM),
            &atomos_reflect::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error)
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_table_it_cannot_read_or_that_does_not_hold_together_ends_it_said() {
    // Partition (no file, no table); oracle: §6a -- a failure said, exit 1.
    let directory = tempfile::tempdir().expect("a directory");
    let missing = directory.path().join("missing.json");
    let out = run(&["mdns", missing.to_str().expect("a path")]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        heads(&out.stderr),
        [head(3, &REFLECTOR_NOT_STARTED)],
        "{out:?}"
    );
    let junk = directory.path().join("junk.json");
    std::fs::write(&junk, "{}").expect("written");
    let out = run(&["ssdp", junk.to_str().expect("a path")]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        heads(&out.stderr),
        [head(3, &REFLECTOR_NOT_STARTED)],
        "{out:?}"
    );
}

#[test]
fn a_network_whose_socket_cannot_be_joined_ends_it_said() {
    // Partition (a card that is there, under an address it does not
    // carry: the group cannot be joined there); oracle: §6a, exit 1.
    let directory = tempfile::tempdir().expect("a directory");
    let path = table_file(
        directory.path(),
        vec![Network {
            name: InterfaceName::LOOPBACK,
            address: Ipv4Addr::new(10, 255, 255, 1),
            prefix: 24,
            routers: Vec::new(),
        }],
    );
    let out = run(&["ssdp", path.to_str().expect("a path")]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        heads(&out.stderr),
        [head(3, &REFLECTOR_NOT_STARTED)],
        "{out:?}"
    );
}

#[test]
fn the_program_tells_systemd_it_is_ready_and_ends_at_sigterm() {
    // State transition (started, ready, terminated); oracle: sd_notify(3)
    // -- READY=1 once serving, STOPPING=1 as it ends -- and exit 0 at
    // SIGTERM, a card that is not there said at Warning. The kit's
    // directory (§5d rule 31), whose path is short wherever it lies.
    let directory =
        atomos_testkit::shallow::directory("reflect").expect("a directory of the test's own");
    let path = table_file(directory.path(), vec![absent()]);
    let notify = UnixDatagram::bind(directory.path().join("notify")).expect("a socket");
    let mut notify = Uninterrupted::new(notify, Timeout::Answer.duration());
    // Started to die with the test's thread, should a wait below fail.
    let mut child = orphanless(PROGRAM)
        .args(["mdns", path.to_str().expect("a path")])
        .env("NOTIFY_SOCKET", directory.path().join("notify"))
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let mut told = [0_u8; 64];
    let length = notify
        .received(|socket| socket.recv(&mut told))
        .expect("told");
    assert_eq!(&told[..length], b"READY=1");
    kill_process(Pid::from_child(child.id()).expect("a child"), Signal::TERM).expect("terminated");
    let length = notify
        .received(|socket| socket.recv(&mut told))
        .expect("told");
    assert_eq!(&told[..length], b"STOPPING=1");
    let ended = atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited");
    let status = child.wait().expect("reaped");
    assert!(ended, "it ended within the bound");
    assert_eq!(status.code(), Some(0));
    let mut journal = String::new();
    child
        .stderr
        .take()
        .expect("its journal")
        .read_to_string(&mut journal)
        .expect("read");
    assert_eq!(
        heads(journal.as_bytes()).first(),
        Some(&head(4, &REFLECTOR_CARD_ABSENT)),
        "{journal}"
    );
}
