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
//! waiting for one still being relayed, which ends on its own.
//!
//! Its listener takes no connection from the drop on, whoever holds a copy
//! of it: it is a listener of atomos-device-simulator's `port` on a port the
//! kernel picks, and the drop shuts it (`port::shut`, CONTRIBUTING.md §5d
//! rule 37) -- a `shutdown(2)` of its reading, which is the socket's, not a
//! descriptor's, and ends the accept its thread waits in. A close alone
//! would not: a program another test starts holds a copy of every
//! descriptor from its fork until it executes (rule 36), and a listener so
//! held still takes connections; nor would a connection of the relay's own
//! to wake it, which a port given up meanwhile would take to whatever took
//! it since.

use std::io::Write as _;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use atomos_cryptography::tls::Uninterrupted;
use atomos_device_simulator::port;
use atomos_testkit::timeout::Timeout;

/// A relay to a server, each client sent a preface first, until this is
/// dropped.
#[derive(Debug)]
pub struct Prefaced {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    /// The relay's listener, a copy of the one its thread takes the
    /// connections on, whose listening the drop ends.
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
    )]
    pub fn start(upstream: u16, preface: Vec<u8>) -> Self {
        let listener = port::listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("a port on the loopback");
        let address = listener.local_addr().expect("the port it was given");
        let listening = listener.try_clone().expect("its listener, shared");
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
        // Its listening ends here, every copy's (the module's words): the
        // listener's wait for a connection ends, and with it its thread reads
        // the word to stop, ends, and closes it. A listener the kernel would
        // not shut -- it shuts a listening socket without fail -- cannot be
        // woken: its thread is left to the process's end rather than waited
        // for.
        let shut = port::shut(&self.listening).is_ok();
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
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    use atomos_device_simulator::port::Kept;

    use super::Prefaced;
    use crate::listening::Transport;

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn each_client_is_sent_the_preface_and_then_what_the_server_says() {
        let server = TcpListener::bind("127.0.0.1:0").expect("a port");
        let upstream = server.local_addr().expect("its address").port();
        // An echo of what it is sent, twice: once for each client.
        let echoing = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut accepted, _) = server.accept().expect("a connection");
                let mut asked = [0_u8; 4];
                accepted.read_exact(&mut asked).expect("asked");
                accepted.write_all(&asked).expect("answered");
            }
        });
        let relay = Prefaced::start(upstream, b"first:".to_vec());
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test asks the copy of a dropped relay's listener whether it still listens; it \
                  takes no connection (decision 0381)"
    )]
    fn once_dropped_it_takes_no_more_connections() {
        // Its port kept beside it (`port::Kept`), so that no other socket
        // is given it once the relay is gone, and a copy of its listener
        // held, as a program another test starts holds one from its fork
        // until it executes (§5d rule 36): once the relay is dropped, a
        // connection to its port is refused, and the copy takes none -- its
        // accept is answered EINVAL, a socket that does not listen.
        let server = TcpListener::bind("127.0.0.1:0").expect("a port");
        let upstream = server.local_addr().expect("its address").port();
        let relay = Prefaced::start(upstream, Vec::new());
        let kept = Kept::beside(relay.address).expect("its port kept");
        let copy = relay.listening.try_clone().expect("a copy of its listener");
        drop(relay);
        let refused = TcpStream::connect(kept.address()).expect_err("refused");
        assert_eq!(
            refused.kind(),
            ErrorKind::ConnectionRefused,
            "{}",
            atomos_error::said(&refused)
        );
        copy.set_nonblocking(true)
            .expect("the copy asked without waiting");
        let unlistened = copy.accept().expect_err("no connection taken");
        assert_eq!(
            unlistened.kind(),
            ErrorKind::InvalidInput,
            "{}",
            atomos_error::said(&unlistened)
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
        let upstream = server.local_addr().expect("its address").port();
        let relay = Prefaced::start(upstream, b"first".to_vec());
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
