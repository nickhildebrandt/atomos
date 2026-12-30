// SPDX-License-Identifier: Apache-2.0

//! A connection to a peer without a bus between them: the D-Bus
//! Specification's "server", a socket one program listens on and another
//! connects to, each end authenticated with `EXTERNAL` and then speaking
//! messages straight to the other -- no `Hello`, no unique names, no
//! sender or destination a bus writes, no match rules. What a message
//! says reaches the one process at the other end of the socket and nobody
//! else: no monitor of a bus sees it (decision 0242).
//!
//! Both ends are here. [`PeerConnection::accept`] is the listening
//! program's side of a socket it accepted, judging the client by the user
//! the kernel says connected (`SO_PEERCRED`); [`PeerConnection::open`] the
//! connecting program's. Every wait is bounded as [`crate::connection`]'s
//! are, on the same wire: what arrives while a call waits is kept, in
//! order and bounded, for [`PeerConnection::receive`].

use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_syscall::fs::OFlags;

use crate::authentication::{GREETING, Guid, Server};
use crate::connection::{Deadline, Error, Wire, connected};
use crate::message::Message;

/// A connection to a peer, authenticated.
#[derive(Debug)]
pub struct PeerConnection {
    wire: Wire,
}

impl PeerConnection {
    /// The server's side of `socket`, a connection it accepted:
    /// authenticated within `within`, as `guid`, the client taken for the
    /// user the kernel says connected, descriptors passed where it asks.
    ///
    /// The connection may hold the client's first messages already, read
    /// in the bytes that end its authentication: a program on the event
    /// loop waits on it as the loop's source, which is dispatched at once
    /// then (`atomos_dbus::waiting::Source`), and one that waits on its
    /// descriptor asks [`PeerConnection::pending`] first.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] where the kernel cannot say who connected,
    /// [`Error::Socket`] where the socket cannot be made not to block,
    /// [`Error::Authentication`] where the client broke the conversation
    /// or failed too often,
    /// [`Error::TimedOut`] where it did not finish in time, and
    /// [`Error::Closed`] where it hung up.
    pub fn accept(socket: OwnedFd, guid: Guid, within: Duration) -> Result<Self, Error> {
        let deadline = Deadline::after(within);
        let peer = atomos_peer::User::of(&socket).map_err(Error::Unnamed)?;
        atomos_syscall::fs::fcntl_setfl(&socket, OFlags::NONBLOCK).map_err(Error::Socket)?;
        let mut wire = Wire::of(socket);
        let mut server = Server::new(guid, peer.uid(), true);
        loop {
            let received = server
                .receive(&wire.take_incoming())
                .map_err(Error::Authentication)?;
            let mut replies = String::new();
            for reply in &received.replies {
                // Writing to a string does not fail.
                let _ = write!(replies, "{reply}\r\n");
            }
            if !replies.is_empty() {
                wire.write(replies.as_bytes(), &[], deadline)?;
            }
            if let Some(begun) = received.begun {
                wire.begin(begun.rest, begun.unix_fds);
                return Ok(Self { wire });
            }
            if !wire.fill(deadline)? {
                return Err(Error::TimedOut(within));
            }
        }
    }

    /// The client's side: a connection to the peer listening at `address`
    /// -- the first of its addresses that takes it -- authenticated within
    /// `within`.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed first, as [`crate::connection::Connection::open`].
    pub fn open(address: &str, within: Duration) -> Result<Self, Error> {
        let deadline = Deadline::after(within);
        Self::authenticated(connected(address, deadline)?, deadline)
    }

    /// The client's side of `socket`, connected already and not blocking
    /// -- the end of a socket pair a program was started with, made not to
    /// block at its creation, as a bus's broker is by its launcher
    /// (`atomos-bus`'s controller) --, authenticated within `within`. The
    /// socket is made so by whoever makes it, never here: a confined
    /// program's filter refuses `fcntl` but to read a descriptor's own
    /// flags (decision 0139), and a socket made not to block at its
    /// creation never blocks a moment.
    ///
    /// # Errors
    ///
    /// As [`PeerConnection::open`].
    pub fn client(socket: OwnedFd, within: Duration) -> Result<Self, Error> {
        Self::authenticated(socket, Deadline::after(within))
    }

    /// The client's side of `socket`, connected and not blocking,
    /// authenticated before `deadline`.
    fn authenticated(socket: OwnedFd, deadline: Deadline) -> Result<Self, Error> {
        let mut wire = Wire::of(socket);
        wire.write(GREETING, &[], deadline)?;
        wire.authenticate(deadline)?;
        Ok(Self { wire })
    }

    /// Its wire: what the dispatcher drives (`crate::dispatch`).
    #[cfg(feature = "event-loop")]
    pub(crate) const fn wire(&mut self) -> &mut Wire {
        &mut self.wire
    }

    /// Whether descriptors may be passed: both ends agreed.
    #[must_use]
    pub const fn unix_fds(&self) -> bool {
        self.wire.unix_fds()
    }

    /// Whether a message is here already -- or what ends the stream, a
    /// header read that breaks the protocol, which the next
    /// [`PeerConnection::receive`] reports at once -- as
    /// [`crate::connection::Connection::pending`].
    #[must_use]
    pub fn pending(&self) -> bool {
        self.wire.pending()
    }

    /// How many messages that came while a call waited were let go, as
    /// [`crate::connection::Connection::let_go`].
    pub const fn let_go(&mut self) -> u64 {
        self.wire.let_go()
    }

    /// `message` sent, within `within`: its serial.
    ///
    /// # Errors
    ///
    /// As [`crate::connection::Connection::send`].
    pub fn send(&mut self, message: &Message, within: Duration) -> Result<NonZeroU32, Error> {
        self.wire.send(message, Deadline::after(within))
    }

    /// `message` sent, within `within`, with `fds` lent: the descriptors
    /// its `h` values index, borrowed for the send and still the sender's
    /// after -- the message declaring them and carrying none
    /// ([`Message::lending`]), as a sender that keeps a descriptor shares
    /// it rather than copying it. Its serial.
    ///
    /// # Errors
    ///
    /// [`Error::Message`] where the message carries descriptors of its own
    /// or declares another number, and otherwise as [`PeerConnection::send`].
    pub fn send_lending(
        &mut self,
        message: &Message,
        fds: &[BorrowedFd<'_>],
        within: Duration,
    ) -> Result<NonZeroU32, Error> {
        if !message.fds().is_empty() {
            return Err(Error::Message(crate::message::Error::Descriptors {
                declared: message.unix_fds(),
                attached: message.fds().len() + fds.len(),
            }));
        }
        self.wire.send_with(message, fds, Deadline::after(within))
    }

    /// `call` sent, and its answer, within `within`.
    ///
    /// # Errors
    ///
    /// As [`crate::connection::Connection::call`].
    pub fn call(&mut self, call: &Message, within: Duration) -> Result<Message, Error> {
        let deadline = Deadline::after(within);
        let serial = self.wire.send(call, deadline)?;
        self.wire.answer(serial, None, deadline)
    }

    /// The next message that came and no call took, within `within`.
    ///
    /// # Errors
    ///
    /// As [`crate::connection::Connection::receive`].
    pub fn receive(&mut self, within: Duration) -> Result<Option<Message>, Error> {
        self.wire.receive(within)
    }
}

impl AsFd for PeerConnection {
    /// The socket: readable when the peer sent something.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.wire.socket().as_fd()
    }
}

#[cfg(feature = "event-loop")]
impl crate::waiting::Watched for PeerConnection {
    /// The socket: readable when the peer sent more; held while a message
    /// is here already ([`PeerConnection::pending`]).
    fn watch(&self) -> crate::waiting::Watch<'_> {
        self.wire.watch()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_namespace::ReverseDomainName;

    use super::PeerConnection;
    use crate::authentication::Guid;
    use crate::connection::Error;
    use crate::message::{Kind, Message};

    const GUID: Guid = Guid::new([0x5a; 16]);

    /// The interface the two ends speak: of no service's.
    const PEER: ReverseDomainName = atomos_namespace::name!("Test", "Peer");
    const WITHIN: Duration = atomos_testkit::timeout::Timeout::Answer.duration();

    /// A server's side and a client's of one socket pair, the client
    /// authenticated on a thread of its own.
    fn pair() -> (PeerConnection, PeerConnection) {
        let (server, client) = UnixStream::pair().expect("a pair");
        // Made not to block by its maker, as `client` takes it.
        client.set_nonblocking(true).expect("not blocking");
        let client = std::thread::spawn(move || {
            PeerConnection::client(OwnedFd::from(client), WITHIN).expect("authenticated")
        });
        let server = PeerConnection::accept(OwnedFd::from(server), GUID, WITHIN).expect("accepted");
        (server, client.join().expect("the client"))
    }

    /// Requirement: a descriptor lent to a send reaches the other end and
    /// stays the sender's, and a message that carries descriptors of its
    /// own lends none beside them. Technique: partition -- lent, and
    /// carried and lent. Oracle: the pipe's bytes, read through what came
    /// and written through what was kept.
    #[test]
    fn a_lent_descriptor_reaches_the_peer_and_stays_the_sender_s() {
        use std::io::{Read as _, Write as _};
        use std::os::fd::AsFd as _;

        let (mut server, mut client) = pair();
        let (reading, writing) = std::io::pipe().expect("a pipe");
        let signal = Message::signal("/a", PEER, "Lent")
            .and_then(|signal| signal.with_body(vec![crate::value::Value::UnixFd(0)]))
            .expect("a signal")
            .lending(1);
        server
            .send_lending(&signal, &[writing.as_fd()], WITHIN)
            .expect("sent");
        let mut came = client
            .receive(WITHIN)
            .expect("received")
            .expect("the signal");
        let fds = came.take_fds();
        assert_eq!(fds.len(), 1);
        std::fs::File::from(fds.into_iter().next().expect("one"))
            .write_all(b"came")
            .expect("written through what came");
        let mut kept = std::fs::File::from(OwnedFd::from(writing));
        kept.write_all(b" kept")
            .expect("written through what was kept");
        drop(kept);
        let mut read = String::new();
        std::fs::File::from(OwnedFd::from(reading))
            .read_to_string(&mut read)
            .expect("read");
        assert_eq!(read, "came kept");
        let (spare, _other) = std::io::pipe().expect("a pipe");
        let carrying = Message::signal("/a", PEER, "Both")
            .expect("a signal")
            .with_fds(vec![OwnedFd::from(spare)]);
        let (lent, _end) = std::io::pipe().expect("a pipe");
        assert!(matches!(
            server.send_lending(&carrying, &[lent.as_fd()], WITHIN),
            Err(Error::Message(_))
        ));
        // A count other than the message declares.
        assert!(matches!(
            server.send_lending(&signal, &[], WITHIN),
            Err(Error::Message(_))
        ));
    }

    #[test]
    fn a_call_and_its_answer_go_straight_between_the_two_ends() {
        let (mut server, mut client) = pair();
        assert!(server.unix_fds() && client.unix_fds());
        let asking = std::thread::spawn(move || {
            let call = Message::method_call("/a", "Ask")
                .and_then(|call| call.with_interface(PEER))
                .and_then(|call| call.with_body(vec!["question".into()]))
                .expect("a call");
            let answer = client.call(&call, WITHIN).expect("answered");
            assert_eq!(answer.body().expect("a body")[0].string(), Some("answer"));
            // A signal the server sent before its answer is kept.
            let signal = client.receive(WITHIN).expect("received").expect("a signal");
            assert_eq!(signal.kind(), Kind::Signal);
            assert_eq!(client.let_go(), 0);
            assert!(!client.pending());
        });
        let call = server.receive(WITHIN).expect("received").expect("a call");
        assert_eq!(call.kind(), Kind::MethodCall);
        // Nobody writes a sender between two peers.
        assert!(call.sender().is_none());
        assert_eq!(call.body().expect("a body")[0].string(), Some("question"));
        let signal = Message::signal("/a", PEER, "Told").expect("a signal");
        server.send(&signal, WITHIN).expect("sent");
        let answer = Message::method_return(&call)
            .and_then(|answer| answer.with_body(vec!["answer".into()]))
            .expect("an answer");
        server.send(&answer, WITHIN).expect("sent");
        asking.join().expect("the client");
    }

    #[test]
    fn a_client_that_does_not_finish_in_time_or_hangs_up_is_not_accepted() {
        let (server, client) = UnixStream::pair().expect("a pair");
        let silent = PeerConnection::accept(OwnedFd::from(server), GUID, Duration::from_millis(50));
        assert!(matches!(silent, Err(Error::TimedOut(_))), "{silent:?}");
        drop(client);
        let (server, client) = UnixStream::pair().expect("a pair");
        drop(client);
        let gone = PeerConnection::accept(OwnedFd::from(server), GUID, WITHIN);
        assert!(matches!(gone, Err(Error::Closed)), "{gone:?}");
    }

    #[test]
    fn a_client_that_breaks_the_conversation_is_not_accepted() {
        let (server, mut client) = UnixStream::pair().expect("a pair");
        std::io::Write::write_all(&mut client, b"AUTH EXTERNAL\r\n").expect("written");
        let refused = PeerConnection::accept(OwnedFd::from(server), GUID, WITHIN);
        assert!(
            matches!(refused, Err(Error::Authentication(_))),
            "{refused:?}"
        );
    }

    #[test]
    fn a_client_that_names_another_user_is_rejected_and_may_try_again() {
        let (server, mut client) = UnixStream::pair().expect("a pair");
        let talking = std::thread::spawn(move || {
            // Another user's id, in hexadecimal ASCII: rejected, then the
            // socket's own.
            std::io::Write::write_all(&mut client, b"\0AUTH EXTERNAL 3939393939\r\n")
                .expect("written");
            let mut said = [0_u8; 64];
            let read = std::io::Read::read(&mut client, &mut said).expect("read");
            assert_eq!(&said[..read], b"REJECTED EXTERNAL\r\n");
            std::io::Write::write_all(&mut client, b"AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n")
                .expect("written");
            client
        });
        let accepted = PeerConnection::accept(OwnedFd::from(server), GUID, WITHIN);
        let _client = talking.join().expect("the client");
        let accepted = accepted.expect("accepted");
        // It asked for no descriptors.
        assert!(!accepted.unix_fds());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_client_opens_a_connection_to_a_listening_peer_by_its_address() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bound");
        let serving = std::thread::spawn(move || {
            let (socket, _) =
                std::os::unix::net::UnixListener::accept(&listener).expect("accepted");
            let mut server =
                PeerConnection::accept(OwnedFd::from(socket), GUID, WITHIN).expect("accepted");
            let call = server.receive(WITHIN).expect("received").expect("a call");
            server
                .send(&Message::method_return(&call).expect("an answer"), WITHIN)
                .expect("sent");
        });
        let mut client =
            PeerConnection::open(&format!("unix:path={}", path.display()), WITHIN).expect("opened");
        let call = Message::method_call("/", "Ping")
            .and_then(|call| call.with_interface(PEER))
            .expect("a call");
        assert_eq!(
            client.call(&call, WITHIN).expect("answered").kind(),
            Kind::MethodReturn
        );
        assert!(
            std::os::fd::AsFd::as_fd(&client)
                .try_clone_to_owned()
                .is_ok()
        );
        serving.join().expect("the server");
        assert!(PeerConnection::open("unix:path=/nonexistent/socket", WITHIN).is_err());
    }

    /// The server's end of a connection whose client wrote `after` in the
    /// same write as the end of its authentication -- read with it, so
    /// that the socket never says it --, and the client's raw end.
    pub(crate) fn written_with_the_authentication(after: &[u8]) -> (PeerConnection, UnixStream) {
        let (server, mut client) = UnixStream::pair().expect("a pair");
        let bytes = [crate::authentication::GREETING, after].concat();
        std::io::Write::write_all(&mut client, &bytes).expect("written");
        let server = PeerConnection::accept(OwnedFd::from(server), GUID, WITHIN).expect("accepted");
        (server, client)
    }

    /// Verifies: REQ-BUS-156. Technique: partition, fault-injection.
    /// Oracle: specification.
    ///
    /// A header's start that breaks the protocol, read with the end of the
    /// authentication: pending, so that no wait sleeps over it, and
    /// reported by the next receive, after which the stream is broken for
    /// good and stays pending -- its next receive answers at once. One
    /// header for each way its start can break: an order no byte names,
    /// fields longer than an array may be, a message longer than a message
    /// may be. A whole call is pending; less than a header's start, or a
    /// whole header with its body still to come, is not.
    #[test]
    fn a_header_that_breaks_the_protocol_is_pending_and_reported_by_the_next_receive() {
        let header = |order: u8, body: u32, fields: u32| {
            let mut header = vec![order, 1, 0, 1];
            header.extend(body.to_le_bytes());
            header.extend(1_u32.to_le_bytes());
            header.extend(fields.to_le_bytes());
            header
        };
        for broken in [
            header(b'x', 0, 0),
            header(b'l', 0, (64 << 20) + 1),
            header(b'l', 128 << 20, 0),
        ] {
            let (mut server, _client) = written_with_the_authentication(&broken);
            assert!(server.pending(), "{broken:?}");
            let reported = server.receive(WITHIN);
            assert!(matches!(reported, Err(Error::Message(_))), "{reported:?}");
            assert!(server.pending());
            let again = server.receive(WITHIN);
            assert!(matches!(again, Err(Error::Broken)), "{again:?}");
        }
        let whole = Message::method_call("/a", "Ask")
            .and_then(|call| call.with_interface(PEER))
            .and_then(|call| call.encode(std::num::NonZeroU32::MIN))
            .expect("a call");
        let (mut server, _client) = written_with_the_authentication(&whole);
        assert!(server.pending());
        let came = server.receive(Duration::ZERO).expect("received");
        assert_eq!(came.map(|came| came.kind()), Some(Kind::MethodCall));
        assert!(!server.pending());
        for unfinished in [&whole[..15], &whole[..16], &whole[..whole.len() - 1]] {
            let (server, _client) = written_with_the_authentication(unfinished);
            assert!(!server.pending(), "{unfinished:?}");
        }
    }
}
