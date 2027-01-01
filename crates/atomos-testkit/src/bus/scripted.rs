// SPDX-License-Identifier: Apache-2.0

//! A bus whose every byte a test writes: one connection accepted on a
//! socket in a shallow directory of the test's own, authenticated by
//! atomos-dbus's own server side ([`Server`]), and then whatever the
//! test's script says -- a `Hello` answered, a message read and answered,
//! bytes no bus would send. What a real bus never does is how a client's
//! refusals are reached; the bus of [`super::Bus`] is for everything else.

use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Duration;

use atomos_dbus::authentication::{Begun, Guid, Server};
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;

use crate::peers::{readable, waiting};
use crate::timeout::Timeout;

/// The one connection a [`Scripted`] bus accepted, from the bus's side.
#[derive(Debug)]
pub struct Client {
    /// The socket.
    stream: UnixStream,
    /// What came and was not read as a message yet.
    incoming: Vec<u8>,
    /// The serial of the bus's last message.
    serial: u32,
}

impl Client {
    /// The client authenticated by atomos-dbus's server, agreeing to pass
    /// descriptors where `unix_fds`: what came after its `BEGIN`, kept as
    /// the start of its first message.
    ///
    /// # Panics
    ///
    /// Where the client does not authenticate as the specification says,
    /// or the socket fails: the script fails, and [`Scripted::ended`] fails
    /// the test.
    pub fn authenticate(&mut self, unix_fds: bool) -> Begun {
        let peer = atomos_syscall::net::sockopt::socket_peercred(&self.stream)
            .expect("its peer")
            .uid
            .as_raw();
        let mut server = Server::new(Scripted::GUID, peer, unix_fds);
        loop {
            let bytes = self.read_some();
            assert!(
                !bytes.is_empty(),
                "the client closed the connection during the authentication"
            );
            let received = server.receive(&bytes).expect("authenticated");
            for reply in &received.replies {
                self.stream
                    .write_all(format!("{reply}\r\n").as_bytes())
                    .expect("answered");
            }
            if let Some(begun) = received.begun {
                self.incoming.clone_from(&begun.rest);
                return begun;
            }
        }
    }

    /// The client's `Hello` read and answered with [`Scripted::UNIQUE`].
    ///
    /// # Panics
    ///
    /// Where the client's first message is not `Hello`.
    pub fn welcome(&mut self) {
        let hello = self.message();
        assert_eq!(hello.member().map(AsRef::as_ref), Some("Hello"));
        self.answer(&hello, vec![Scripted::UNIQUE.into()]);
    }

    /// What the socket has now, at least a byte: none where the client
    /// closed it.
    ///
    /// # Panics
    ///
    /// Where the socket fails, or the client sends nothing within
    /// [`Timeout::Start`].
    pub fn read_some(&mut self) -> Vec<u8> {
        // Waited for within its end; then read, as much as there is.
        assert!(
            readable(&self.stream, Timeout::Start),
            "the client sent nothing within {:?}",
            Timeout::Start.duration()
        );
        let mut chunk = vec![0_u8; 64 * 1024];
        let count = self.stream.read(&mut chunk).expect("read");
        chunk.truncate(count);
        chunk
    }

    /// The next message the client sent.
    ///
    /// # Panics
    ///
    /// Where the client closed the connection first, or sent bytes that
    /// are no message.
    pub fn message(&mut self) -> Message {
        loop {
            if let Some(length) = Message::length(&self.incoming).expect("a frame")
                && self.incoming.len() >= length
            {
                let bytes: Vec<u8> = self.incoming.drain(..length).collect();
                return Message::read(&bytes).expect("a message the client wrote");
            }
            let more = self.read_some();
            assert!(!more.is_empty(), "the client closed the connection");
            self.incoming.extend(more);
        }
    }

    /// `message` sent, from the bus, with the bus's next serial: that
    /// serial.
    ///
    /// # Panics
    ///
    /// Where the message cannot be written or sent.
    pub fn send(&mut self, message: &Message) -> u32 {
        let (serial, bytes) = self.encoded(message);
        self.write(&bytes);
        serial
    }

    /// `message` written as the bus would send it next, not sent: its
    /// serial and its bytes, for a test to break before it writes them.
    ///
    /// # Panics
    ///
    /// Where the message cannot be written.
    pub fn encoded(&mut self, message: &Message) -> (u32, Vec<u8>) {
        self.serial += 1;
        let bytes = message
            .encode(NonZeroU32::new(self.serial).expect("counted from 1"))
            .expect("a message the test wrote");
        (self.serial, bytes)
    }

    /// `call` answered with `body`, from the bus.
    ///
    /// # Panics
    ///
    /// Where the answer cannot be made or sent.
    pub fn answer(&mut self, call: &Message, body: Vec<Value>) {
        let answer = Message::method_return(call)
            .and_then(|answer| answer.with_sender("org.freedesktop.DBus"))
            .and_then(|answer| answer.with_body(body))
            .expect("an answer");
        self.send(&answer);
    }

    /// `call` refused with the error `name` saying `text`, from the bus --
    /// as a bus refuses a call of its own methods, which a client believes
    /// from the bus alone.
    ///
    /// # Panics
    ///
    /// Where the refusal cannot be made or sent.
    pub fn refuse(&mut self, call: &Message, name: ReverseDomainName, text: &str) {
        let refusal = Message::error(call, name, text)
            .and_then(|refusal| refusal.with_sender("org.freedesktop.DBus"))
            .expect("a refusal");
        self.send(&refusal);
    }

    /// `bytes` written as they are.
    ///
    /// # Panics
    ///
    /// Where the socket fails.
    pub fn write(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("written");
    }

    /// The socket, for what the script does with it beyond bytes: a
    /// descriptor passed beside them, a wait for the client.
    #[must_use]
    pub const fn stream(&self) -> &UnixStream {
        &self.stream
    }
}

/// A bus a test scripts: where it is, and what its script ended with.
#[derive(Debug)]
pub struct Scripted {
    /// Where it is, as a connection is told.
    address: String,
    /// How the script ended: its panic, where it failed.
    ended: mpsc::Receiver<std::thread::Result<()>>,
    /// The directory its socket is in, removed with it.
    _directory: crate::shallow::Directory,
}

impl Scripted {
    /// The GUID the bus says.
    pub const GUID: Guid = Guid::new([0x5a; 16]);

    /// The unique name [`Client::welcome`] gives.
    pub const UNIQUE: &str = ":1.1";

    /// A pause no wait of a client's reaches: what a script waits in where
    /// it is to answer nothing.
    pub const SILENCE: Duration = Timeout::Answer.duration();

    /// A bus, listening once this returns, that hands the one connection
    /// it accepts to `script`, on a thread of its own.
    ///
    /// # Panics
    ///
    /// Where its directory, its socket or its thread cannot be made.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
    )]
    pub fn serve(script: impl FnOnce(&mut Client) + Send + 'static) -> Self {
        let (directory, listener) = super::listening("dbus-scripted");
        let address = format!(
            "unix:path={}",
            directory.path().join(super::SOCKET).display()
        );
        let (sender, ended) = mpsc::channel();
        std::thread::Builder::new()
            .name("atomos-scripted-bus".to_owned())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // Every wait of the script's has its end: the client's
                    // coming, and each of its reads.
                    assert!(
                        waiting(&listener),
                        "no client came within {:?}",
                        Timeout::Start.duration()
                    );
                    let (stream, _) = listener.accept().expect("a client");
                    let mut client = Client {
                        stream,
                        incoming: Vec::new(),
                        serial: 0,
                    };
                    script(&mut client);
                }));
                let _ = sender.send(outcome);
            })
            .expect("the script's thread");
        Self {
            address,
            ended,
            _directory: directory,
        }
    }

    /// Where it is, as a connection is told: `unix:path=...`.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Waits for the script's end, within [`Timeout::Answer`], and fails
    /// the test where the script failed.
    ///
    /// # Panics
    ///
    /// Where the script failed, or did not end in time.
    pub fn ended(self) {
        let outcome = self
            .ended
            .recv_timeout(Timeout::Answer.duration())
            .expect("the scripted bus's script ends");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }
}
