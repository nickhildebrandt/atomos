// SPDX-License-Identifier: Apache-2.0

//! A resolver asked by the threat feeds' lookup (`atomos_feeds::asked`)
//! whose answer is cut short and asked again over TCP (RFC 7766 section
//! 5), where the test plays the server at the other end of both
//! transports: a file of tests alone, so that the accept its server makes
//! is granted to tests and to no program (D-20261231-1857-2).

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

use atomos_dns::message::{self, Flag, Message};
use atomos_feeds::asked::{Error, Kind, PATIENCE, asked};
use atomos_feeds::name;

/// An answer cut short is asked again over TCP (RFC 7766 section 5),
/// and an answer there to another query is said so. Technique: error
/// guessing, a server whose two transports disagree. Oracle:
/// atomos-dns-exchange's contract (`Unanswered::Unasked`).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test plays the server at the other end and accepts its own client, granted to \
              this file of tests alone (D-20261231-1857-2) until 01-tcpaccepting brings an \
              accept a test can use"
)]
fn an_answer_over_tcp_to_another_query_is_said_so() {
    // One port number for both, as a resolver listens: another tried
    // where another test holds the number for UDP.
    let (socket, listener) = (0..16)
        .find_map(|_| {
            let listener =
                std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
            let address = listener.local_addr().expect("its address");
            UdpSocket::bind(address)
                .ok()
                .map(|socket| (socket, listener))
        })
        .expect("a port number free for both");
    let SocketAddr::V4(server) = socket.local_addr().expect("its address") else {
        panic!("an IPv4 socket");
    };
    let cut = std::thread::spawn(move || {
        let mut question = vec![0_u8; 512];
        let (length, client) = socket.recv_from(&mut question).expect("a question");
        let mut reply = Message::reply_to(&message::read(&question[..length]).expect("one"));
        reply.flags = reply.flags.with(Flag::Truncated, true);
        socket
            .send_to(&reply.bytes().expect("a reply"), client)
            .expect("answered");
    });
    let other = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection");
        let asked = atomos_dns::tcp::read(&mut stream)
            .expect("a query")
            .expect("one before the end");
        let mut reply = Message::reply_to(&message::read(&asked).expect("one"));
        reply.id ^= 1;
        atomos_dns::tcp::write(&mut stream, &reply.bytes().expect("a reply")).expect("sent");
    });
    let named = name::read("c2.example.net").expect("a name");
    let Err(Error::Unanswered { server: said, why }) = asked(server, &named, Kind::A, PATIENCE)
    else {
        panic!("answered");
    };
    cut.join().expect("served");
    other.join().expect("served");
    assert_eq!(said, server);
    assert_eq!(why, "the server answered another query");
}
