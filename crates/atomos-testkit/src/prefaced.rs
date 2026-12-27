// SPDX-License-Identifier: Apache-2.0

//! A server that says something before its first word: a relay on the
//! loopback to a real server, which sends each client a preface of bytes,
//! then passes on what either side says to the other, as it was said.
//!
//! What a TLS client must take or refuse before the server's hello -- an
//! alert of the level `warning`, a `HelloRequest` -- is sent by no server
//! asked to, `openssl s_server` included; standing this in front of one
//! makes a server that sends it, and every handshake after it the real
//! server's own (decision 0066). Each connection is relayed to its end on
//! a thread of its own; the relay stops taking connections when it is
//! dropped, its listener closed by the time the drop returns -- without
//! waiting for one still being relayed, which ends on its own. Its port
//! refuses from the drop on: its listening is ended by a `shutdown(2)` of
//! its reading, after which Linux takes no connection on it
//! (`inet_shutdown`, a listening socket disconnected) and its `accept(2)`
//! answers `EINVAL`, which ends the thread that takes the connections --
//! never by a connection of its own, which a port given up meanwhile would
//! take to whatever took it since.

use std::io::Write as _;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use atomos_cryptography::tls::Uninterrupted;

use crate::port::Port;
use crate::timeout::Timeout;

/// A relay to a server, each client sent a preface first, until this is
/// dropped.
#[derive(Debug)]
pub struct Prefaced {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    /// The relay's listening socket, its listening ended on the drop.
    listening: TcpListener,
    /// The thread that takes the connections, and holds the listener.
    taking: Option<JoinHandle<()>>,
}

impl Prefaced {
    /// A relay to the loopback's `upstream` port that sends each client
    /// `preface` before anything the server says.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    pub fn start(upstream: u16, preface: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        // The number alone is kept: the listener holds the port while its
        // thread serves, and a drop gives it up -- a Port's duplicate would
        // keep the socket listening after the relay's end.
        let address = Port::of_listener(&listener)
            .expect("the port it was given")
            .address();
        let listening = listener.try_clone().expect("the listener, shared");
        let stop = Arc::new(AtomicBool::new(false));
        let preface = Arc::new(preface);
        let taking = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                let clients = listener
                    .incoming()
                    .take_while(|_| !stop.load(Ordering::SeqCst))
                    .flatten();
                for client in clients {
                    // A server that is not there is the client's to find
                    // out: its connection is closed.
                    let preface = Arc::clone(&preface);
                    std::thread::spawn(move || {
                        let _ = relay(client, upstream, &preface);
                    });
                }
            }
        });
        Self {
            address,
            stop,
            listening,
            taking: Some(taking),
        }
    }

    /// The port a client asks the relay on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.address.port()
    }
}

impl Drop for Prefaced {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Its port refuses from here on, and the listener's wait for a
        // connection ends with the word to stop (the module's words). Its
        // thread ends, and closes it, once it has read the word. Where the
        // listening could not be ended, the listener waits on, and is left
        // to the process's end.
        let shut = atomos_syscall::net::shutdown_reading(&self.listening).is_ok();
        let _ = self.taking.take().filter(|_| shut).map(JoinHandle::join);
    }
}

/// `client` relayed to the loopback's `upstream` port to its end, sent
/// `preface` first -- or until a side has been silent for longer than a
/// server of the test's own answers in, [`Timeout::Answer`], when it has
/// gone and the relay is given up.
fn relay(mut client: TcpStream, upstream: u16, preface: &[u8]) -> Result<(), std::io::Error> {
    let server = TcpStream::connect(("127.0.0.1", upstream))?;
    client.write_all(preface)?;
    let back = std::thread::spawn({
        let (from, to) = (server.try_clone()?, client.try_clone()?);
        move || passed(Uninterrupted::new(from, Timeout::Answer.duration()), to)
    });
    passed(
        Uninterrupted::new(client, Timeout::Answer.duration()),
        server,
    );
    let _ = back.join();
    Ok(())
}

/// What `from` says passed on to `to` until it says no more, or `to` takes
/// no more, and `to` told so.
fn passed(mut from: Uninterrupted<TcpStream>, mut to: TcpStream) {
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.shutdown(Shutdown::Write);
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    use super::Prefaced;
    use crate::listening::Transport;
    use crate::port::Port;

    #[test]
    fn each_client_is_sent_the_preface_and_then_what_the_server_says() {
        let server = TcpListener::bind("127.0.0.1:0").expect("a port");
        let upstream = Port::of_listener(&server).expect("its port");
        // An echo of what it is sent, twice: once for each client.
        let echoing = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut accepted, _) = server.accept().expect("a connection");
                let mut asked = [0_u8; 4];
                accepted.read_exact(&mut asked).expect("asked");
                accepted.write_all(&asked).expect("answered");
            }
        });
        let relay = Prefaced::start(upstream.number(), b"first:".to_vec());
        for asked in [b"ping", b"pong"] {
            let mut client = TcpStream::connect(("127.0.0.1", relay.port())).expect("connected");
            client.write_all(asked).expect("asked");
            let mut heard = Vec::new();
            client.read_to_end(&mut heard).expect("heard to the end");
            assert_eq!(heard, [&b"first:"[..], asked].concat());
        }
        echoing.join().expect("the server");
    }

    #[test]
    fn once_dropped_it_takes_no_more_connections() {
        let server = TcpListener::bind("127.0.0.1:0").expect("a port");
        let upstream = Port::of_listener(&server).expect("its port");
        let relay = Prefaced::start(upstream.number(), Vec::new());
        let port = relay.port();
        drop(relay);
        // Its listening ended by the drop itself, with nothing to wait for:
        // the port is given back at once -- bound here, never listening, so
        // that no other test takes it, nor a connection's own end, and a
        // connection to it is refused.
        let held = atomos_syscall::net::socket(
            atomos_syscall::net::AddressFamily::INET,
            atomos_syscall::net::SocketType::STREAM,
            None,
        )
        .expect("a socket of the loopback's");
        atomos_syscall::net::bind(
            &held,
            &std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port),
        )
        .expect("the port, given back by the drop");
        let refused = TcpStream::connect(("127.0.0.1", port)).expect_err("refused");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::ConnectionRefused,
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn once_dropped_its_listener_is_closed_while_a_client_is_still_relayed() {
        // Its listener is looked at, never connected to: once the relay is
        // dropped, its port is free, and a connection there reaches whatever
        // took it since -- a receiver of another test's, which counted it
        // refused while its own test waited for a refusal (2026-12-25).
        // A server that takes the relay's connection and never answers: the
        // client's connection is relayed until the test closes it.
        let server = TcpListener::bind("127.0.0.1:0").expect("a port");
        let upstream = Port::of_listener(&server).expect("its port");
        let relay = Prefaced::start(upstream.number(), b"first".to_vec());
        let listening: Vec<u64> = crate::sockets::bound(Transport::Tcp, relay.port())
            .expect("the kernel's sockets")
            .into_iter()
            .filter(crate::sockets::Socket::takes_loopback)
            .map(|socket| socket.inode)
            .collect();
        let &[listener] = listening.as_slice() else {
            panic!("the relay's listener alone: {listening:?}");
        };
        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).expect("connected");
        let mut preface = [0_u8; 5];
        client.read_exact(&mut preface).expect("its preface");
        assert!(
            crate::sockets::descriptors()
                .expect("this process's descriptors")
                .contains(&listener),
            "the relay holds its listener"
        );
        drop(relay);
        // This process's descriptors, not the kernel's sockets: a program
        // another test starts meanwhile holds a copy of each until it
        // executes (§5d rule 36).
        assert!(
            !crate::sockets::descriptors()
                .expect("this process's descriptors")
                .contains(&listener),
            "the relay's listener is still open"
        );
        drop(client);
    }

    #[test]
    fn a_client_whose_server_is_not_there_is_closed() {
        // A port nobody listens on, held so: one given up could be
        // another test's by the time the relay connects.
        let (_held, upstream) = crate::listening::refusing();
        let upstream = upstream.port();
        let relay = Prefaced::start(upstream, b"first".to_vec());
        let mut client = TcpStream::connect(("127.0.0.1", relay.port())).expect("connected");
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).expect("closed");
        assert_eq!(heard, b"");
    }
}
