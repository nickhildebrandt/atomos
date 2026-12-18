// SPDX-License-Identifier: Apache-2.0

//! A client's close of a connection, as the kernel's socket diagnostics see
//! it and as the test host counts it: at once, before the client can ask for
//! the next one.
//!
//! **Why a binary of its own.** A close is the last `close(2)` of a socket's
//! descriptor only where nothing else holds one. A thread that starts a
//! program forks, and its child carries a copy of every descriptor of the
//! process until it executes the program (rust-lang/rust#114554, the hazard
//! [`atomos_testkit::executable`] answers): a close on another thread in
//! that window leaves the connection open -- truly, no `FIN` sent -- until
//! the child's descriptors marked close on exec are closed, and the kernel
//! says so. No test of this binary starts a program, so no fork holds what
//! these tests close: what they hold is so by construction, not by timing.
//! The test kit's own tests start programs (`listening`, `executable`), and
//! run beside each other in one process; these are not among them.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

use atomos_testkit::held::Diagnostics;
use atomos_testkit::hosted::{Fault, Hosted};

/// The address `hosted` listens on.
fn address_of(hosted: &Hosted) -> SocketAddr {
    hosted
        .url("")
        .trim_start_matches("http://")
        .parse()
        .expect("the host's address")
}

#[test]
fn a_client_s_end_is_closed_the_moment_its_close_returns_with_or_without_an_answer_unread() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let server = listener.local_addr().expect("its address");
    let mut diagnostics = Diagnostics::new(server).expect("the kernel's socket diagnostics");
    // An orderly close: the end orphaned, its FIN on the way.
    let closed = TcpStream::connect(server).expect("connected");
    let (_first, _) = listener.accept().expect("accepted");
    let address = closed.local_addr().expect("its address");
    assert!(diagnostics.held(address, server).expect("asked").is_some());
    drop(closed);
    assert_eq!(diagnostics.held(address, server).expect("asked"), None);
    // An answer left unread, as a client that gives a transfer up leaves
    // one: the close resets the connection.
    let given_up = TcpStream::connect(server).expect("connected");
    let (answering, _) = listener.accept().expect("accepted");
    (&answering).write_all(b"never read").expect("answered");
    let address = given_up.local_addr().expect("its address");
    drop(given_up);
    assert_eq!(diagnostics.held(address, server).expect("asked"), None);
    drop(answering);
}

#[test]
fn a_connection_its_client_closed_is_never_counted_beside_its_next_however_late_the_host_notices() {
    // The flake of the fetch scheduler's concurrency test (2026-12-18),
    // made to happen every time. A client gives a connection up while the
    // host's thread of it is busy -- here held, as a burst's first answer
    // is, which reads nothing meanwhile -- and opens the next at once. The
    // host's thread notices the first one's end only once the second's
    // request has released it: counted from when the host noticed, the two
    // were open at once, which the client never had.
    let hosted = Hosted::start();
    hosted.host(
        "/held",
        vec![7; 64],
        Fault {
            gathered: Some(2),
            ..Fault::default()
        },
    );
    let address = address_of(&hosted);
    let mut first = TcpStream::connect(address).expect("the host is there");
    first
        .write_all(b"GET /held HTTP/1.1\r\n\r\n")
        .expect("asked");
    drop(first);
    let mut second = TcpStream::connect(address).expect("the host is there");
    second
        .write_all(b"GET /held HTTP/1.1\r\n\r\n")
        .expect("asked");
    second
        .shutdown(std::net::Shutdown::Write)
        .expect("nothing more to ask");
    let mut answer = Vec::new();
    second.read_to_end(&mut answer).expect("answered");
    assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"), "{answer:?}");
    assert_eq!(hosted.accepted(), 2);
    assert_eq!(
        hosted.most_open(),
        1,
        "the first was closed before the second was asked for"
    );
}
