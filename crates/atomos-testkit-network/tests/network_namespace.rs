// SPDX-License-Identifier: Apache-2.0

//! A network of a test process's own, as a target whose `main` is
//! `atomos_testkit_network::network_namespace::run` has it: its answering
//! stand-in answers as a resolver of the world, its silent one says
//! nothing, nothing beyond the loopback is reached, a program the test
//! starts runs as the test's user with no capability, as the test's own
//! process holds none, and a network that cannot be made fails every test
//! with its reason.
//!
//! The target starts itself again for what a process of its own is needed
//! for, as the variable [`ROLE`] says: [`CAPABILITIES`] to say what a
//! program it starts holds, [`TWICE`] to be a target whose network names
//! one address twice.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::ExitCode;

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::PORT;
use atomos_dns::message::{self, CLASS_IN, Data, Flag, Flags, Message, Question, TYPE_NS};
use atomos_dns::name::Name;
use atomos_dns::tcp;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_network::namespaces::Test;
use atomos_testkit_network::network_namespace::Resolver;

/// The variable that tells a process of this target what it is started as.
const ROLE: &str = "ATOMOS_TESTKIT_NETWORK_ROLE";

/// A program the test starts, which says its user and capabilities.
const CAPABILITIES: &str = "capabilities";

/// A target whose network names one address twice.
const TWICE: &str = "twice";

/// The answering stand-in.
const ANSWERING: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));

/// The silent stand-in, in the documentation's range (RFC 5737).
const SILENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let role = std::env::var(ROLE).unwrap_or_default();
    if role == CAPABILITIES {
        // What `/proc` says of this process: its user and what it holds.
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        for line in status.lines() {
            if line.starts_with("Uid:") || line.starts_with("CapEff:") {
                println!("{line}");
            }
        }
        return ExitCode::SUCCESS;
    }
    let resolvers = if role == TWICE {
        vec![Resolver::Answering(SILENT), Resolver::Silent(SILENT)]
    } else {
        vec![Resolver::Answering(ANSWERING), Resolver::Silent(SILENT)]
    };
    atomos_testkit_network::network_namespace::run(
        &resolvers,
        &[
            Test {
                name: "an_answering_stand_in_answers_each_query_and_ends_at_what_is_no_query",
                body: an_answering_stand_in_answers_each_query_and_ends_at_what_is_no_query,
            },
            Test {
                name: "a_silent_stand_in_takes_the_question_and_says_nothing",
                body: a_silent_stand_in_takes_the_question_and_says_nothing,
            },
            Test {
                name: "nothing_beyond_the_loopback_is_reached",
                body: nothing_beyond_the_loopback_is_reached,
            },
            Test {
                name: "a_program_the_test_starts_runs_as_its_user_with_no_capability",
                body: a_program_the_test_starts_runs_as_its_user_with_no_capability,
            },
            Test {
                name: "a_network_that_cannot_be_made_fails_every_test_with_its_reason",
                body: a_network_that_cannot_be_made_fails_every_test_with_its_reason,
            },
        ],
    )
}

/// A query for the root's name servers, after its length, with `id`.
fn framed(id: u16, flags: Flags) -> Vec<u8> {
    let mut framed = Vec::new();
    tcp::write(&mut framed, &query(id, flags)).expect("a short query");
    framed
}

/// A query for the root's name servers, with `id`.
fn query(id: u16, flags: Flags) -> Vec<u8> {
    Message {
        id,
        flags,
        questions: vec![Question {
            name: Name::root(),
            kind: TYPE_NS,
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .expect("a query")
}

/// The message `stream` answers with next, after its length.
fn heard(stream: &mut Uninterrupted<TcpStream>) -> Message {
    let answer = tcp::read(stream)
        .expect("an answer")
        .expect("one before the end");
    message::read(&answer).expect("a message")
}

fn an_answering_stand_in_answers_each_query_and_ends_at_what_is_no_query() {
    let mut asking = Uninterrupted::new(
        TcpStream::connect(SocketAddr::new(ANSWERING, PORT)).expect("a connection"),
        Timeout::Answer.duration(),
    );
    let recursive = Flags::default().with(Flag::RecursionDesired, true);
    // Two queries on one connection, answered in the order they came.
    for id in [0xa705, 0x0001] {
        asking.write_all(&framed(id, recursive)).expect("asked");
        let said = heard(&mut asking);
        assert_eq!(said.id, id);
        assert!(said.flags.has(Flag::Response));
        assert_eq!(said.answers.len(), 13, "the root's name servers");
        assert!(
            said.answers
                .iter()
                .all(|record| matches!(record.data, Data::NameServer(_))),
            "{said:?}"
        );
    }
    // A response is no query: the connection ends, as a resolver ends one.
    asking
        .write_all(&framed(2, Flags::default().with(Flag::Response, true)))
        .expect("sent");
    let mut rest = Vec::new();
    assert_eq!(asking.read_to_end(&mut rest).expect("its end"), 0);
    // An asker that ends its stream between two queries is answered what
    // it asked, and the stand-in ends the connection in turn (a stream that
    // ends where a message would begin, RFC 1035 section 4.2.2).
    let stream = TcpStream::connect(SocketAddr::new(ANSWERING, PORT)).expect("a connection");
    let mut asking = Uninterrupted::new(
        stream.try_clone().expect("its other end"),
        Timeout::Answer.duration(),
    );
    asking.write_all(&framed(0x0002, recursive)).expect("asked");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("ended between queries");
    assert_eq!(heard(&mut asking).id, 0x0002);
    let mut rest = Vec::new();
    assert_eq!(asking.read_to_end(&mut rest).expect("its end"), 0);
}

fn a_silent_stand_in_takes_the_question_and_says_nothing() {
    let asking = TcpStream::connect(SocketAddr::new(SILENT, PORT)).expect("taken");
    let mut held = Uninterrupted::new(
        asking.try_clone().expect("its other end"),
        Timeout::Answer.duration(),
    );
    held.write_all(&framed(0xa705, Flags::default()))
        .expect("asked");
    // The asker gives up, as a probe whose patience ran out does: the
    // stand-in closes in turn, and has said nothing at all.
    asking
        .shutdown(std::net::Shutdown::Write)
        .expect("given up");
    let mut said = Vec::new();
    held.read_to_end(&mut said).expect("its end");
    assert_eq!(said, Vec::<u8>::new(), "not a word");
}

fn nothing_beyond_the_loopback_is_reached() {
    // An address no stand-in holds: the kernel has no route to it, and
    // says so at once rather than send anything.
    for elsewhere in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), PORT),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112)), PORT),
    ] {
        let refused = TcpStream::connect_timeout(&elsewhere, Timeout::Answer.duration())
            .expect_err("no route");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::NetworkUnreachable,
            "{elsewhere}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// This target's binary started again as `role`, with `arguments`.
fn this_binary_as(role: &str, arguments: &[&str]) -> std::process::Output {
    Run::new(std::env::current_exe().expect("this binary"))
        .env(ROLE, role)
        .args(arguments)
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn a_program_the_test_starts_runs_as_its_user_with_no_capability() {
    let ran = this_binary_as(CAPABILITIES, &[]);
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(ran.status.success(), "{said}");
    let user = atomos_syscall::process::geteuid().as_raw();
    let lines: Vec<Vec<&str>> = said
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let user = user.to_string();
    assert_eq!(
        lines,
        [
            vec!["Uid:", &user, &user, &user, &user],
            vec!["CapEff:", "0000000000000000"],
        ],
        "the test's user, and nothing the namespace gives its creator"
    );
    // Nor does the test's own process, which made the network.
    let own = std::fs::read_to_string("/proc/self/status").expect("its status");
    assert!(
        own.lines()
            .any(|line| line.split_whitespace().eq(["CapEff:", "0000000000000000"])),
        "{own}"
    );
}

fn a_network_that_cannot_be_made_fails_every_test_with_its_reason() {
    // Every test of the target, none of which runs: nothing recurses.
    let ran = this_binary_as(TWICE, &[]);
    let said = String::from_utf8_lossy(&ran.stdout);
    assert_eq!(ran.status.code(), Some(101), "{said}");
    assert!(
        said.contains(
            "no network of the process's own: 192.0.2.53 on the loopback: File exists (os \
             error 17)"
        ),
        "the step and the kernel's word: {said}"
    );
    assert!(said.contains("0 passed; 5 failed"), "every test: {said}");
    // Listed, it enters nothing, and lists every test.
    let listed = this_binary_as(TWICE, &["--list"]);
    let said = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.status.success(), "{said}");
    assert_eq!(said.matches(": test").count(), 5, "{said}");
}
