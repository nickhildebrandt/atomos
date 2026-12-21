// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own making, with atomos-dbus's own server side: one
//! connection accepted on a socket in a directory of its own, authenticated,
//! and then whatever the test's script says -- the portal's questions
//! answered or refused, and bytes no bus would send. What a real bus never
//! does is how the program's refusals are reached.

use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;

use atomos_dbus::authentication::{Guid, Server};
use atomos_dbus::message::Message;
use atomos_testkit::timeout::Timeout;

/// One connection to the fake bus, from the bus's side.
pub(crate) struct Peer {
    stream: UnixStream,
    incoming: Vec<u8>,
    serial: u32,
}

impl Peer {
    /// The client authenticated, and its `Hello` answered.
    fn welcomed(&mut self) {
        let peer = atomos_syscall::net::sockopt::socket_peercred(&self.stream)
            .expect("its peer")
            .uid
            .as_raw();
        let mut server = Server::new(Guid::new([0x5a; 16]), peer, true);
        loop {
            let received = server.receive(&self.read_some()).expect("authenticated");
            for reply in &received.replies {
                self.stream
                    .write_all(format!("{reply}\r\n").as_bytes())
                    .expect("answered");
            }
            if let Some(begun) = received.begun {
                self.incoming.clone_from(&begun.rest);
                break;
            }
        }
        let hello = self.message();
        self.answer(&hello, vec![":1.1".into()]);
    }

    /// What the socket has now: none where the client closed it.
    fn read_some(&mut self) -> Vec<u8> {
        let mut chunk = vec![0_u8; 64 * 1024];
        let count = self.stream.read(&mut chunk).expect("read");
        chunk.truncate(count);
        chunk
    }

    /// The next message the client sent.
    pub(crate) fn message(&mut self) -> Message {
        loop {
            if let Some(length) = Message::length(&self.incoming).expect("a frame")
                && self.incoming.len() >= length
            {
                let bytes: Vec<u8> = self.incoming.drain(..length).collect();
                return Message::read(&bytes)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
            }
            let more = self.read_some();
            assert!(!more.is_empty(), "the client closed the connection");
            self.incoming.extend(more);
        }
    }

    /// `message` sent, from the bus: its serial.
    pub(crate) fn send(&mut self, message: &Message) -> u32 {
        let (serial, bytes) = self.encoded(message);
        self.stream.write_all(&bytes).expect("sent");
        serial
    }

    /// `message` written as the bus would send it next, not sent: its
    /// serial and its bytes, for a test to break before it writes them.
    pub(crate) fn encoded(&mut self, message: &Message) -> (u32, Vec<u8>) {
        self.serial += 1;
        let bytes = message
            .encode(NonZeroU32::new(self.serial).expect("counted from 1"))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        (self.serial, bytes)
    }

    /// `call` answered with `body`, from the bus.
    pub(crate) fn answer(&mut self, call: &Message, body: Vec<atomos_dbus::value::Value>) {
        let answer = Message::method_return(call)
            .and_then(|answer| answer.with_sender("org.freedesktop.DBus"))
            .and_then(|answer| answer.with_body(body))
            .expect("an answer");
        self.send(&answer);
    }

    /// `bytes` written as they are.
    pub(crate) fn write(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("written");
    }
}

/// A fake bus: where it is, and what its script ended with.
pub(crate) struct Fake {
    /// Where it is, as a connection is told.
    pub(crate) address: String,
    ended: mpsc::Receiver<std::thread::Result<()>>,
    _directory: tempfile::TempDir,
}

impl Fake {
    /// A fake bus, listening once this returns, that welcomes the one
    /// connection it accepts and hands it to `script`, on a thread of its
    /// own.
    pub(crate) fn serve(script: impl FnOnce(&mut Peer) + Send + 'static) -> Self {
        // Under the system's temporary directory: the client connects to
        // the socket by its path, which deep in a checkout is longer than a
        // socket's address holds (108 bytes). It is bound through the
        // directory's descriptor (§5d rule 31).
        let directory = tempfile::Builder::new()
            .prefix("atomos-portal-fake-")
            .tempdir()
            .expect("a directory of the test's own");
        let held = std::fs::File::open(directory.path()).expect("the directory");
        let listener = UnixListener::bind(format!("/proc/self/fd/{}/bus", held.as_raw_fd()))
            .expect("listening");
        let (sender, ended) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (stream, _) = listener.accept().expect("a client");
                let mut peer = Peer {
                    stream,
                    incoming: Vec::new(),
                    serial: 0,
                };
                peer.welcomed();
                script(&mut peer);
            }));
            drop(held);
            let _ = sender.send(outcome);
        });
        Self {
            address: format!("unix:path={}", directory.path().join("bus").display()),
            ended,
            _directory: directory,
        }
    }

    /// Waits for the script's end, and fails the test where it failed.
    pub(crate) fn ended(self) {
        let outcome = self
            .ended
            .recv_timeout(Timeout::Answer.duration())
            .expect("the fake bus's script ends");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }
}
