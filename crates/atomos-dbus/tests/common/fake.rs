// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own making, with this crate's own server side: one
//! connection accepted on a socket in a directory of its own, authenticated
//! by [`Server`], and then whatever the test's script says -- a `Hello`
//! answered, a message read, bytes no bus would send. What a real bus
//! never does is how the client's refusals are reached.

use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::time::Duration;

use atomos_dbus::authentication::{Begun, Guid, Server};
use atomos_dbus::message::Message;
use atomos_testkit::timeout::Timeout;

/// The GUID the fake bus says.
pub(crate) const GUID: Guid = Guid::new([0x5a; 16]);

/// The unique name the fake bus gives.
pub(crate) const UNIQUE: &str = ":1.1";

/// One connection to the fake bus, from the bus's side.
pub(crate) struct Peer {
    /// The socket.
    pub(crate) stream: UnixStream,
    /// What came and was not read as a message yet.
    pub(crate) incoming: Vec<u8>,
    serial: u32,
}

impl Peer {
    /// The client authenticated by this crate's server, agreeing to pass
    /// descriptors where `unix_fds`: what came after its `BEGIN`.
    pub(crate) fn authenticate(&mut self, unix_fds: bool) -> Begun {
        let peer = atomos_syscall::net::sockopt::socket_peercred(&self.stream)
            .expect("its peer")
            .uid
            .as_raw();
        let mut server = Server::new(GUID, peer, unix_fds);
        loop {
            let received = server.receive(&self.read_some()).expect("authenticated");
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

    /// What the socket has now, at least a byte: none where the client
    /// closed it.
    pub(crate) fn read_some(&mut self) -> Vec<u8> {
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

    /// `message` sent, from the bus, with a serial of the bus's own.
    pub(crate) fn send(&mut self, message: &Message) {
        self.serial += 1;
        let bytes = message
            .encode(NonZeroU32::new(self.serial).expect("counted from 1"))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        self.stream.write_all(&bytes).expect("sent");
    }

    /// The client's `Hello` read and answered with [`UNIQUE`].
    pub(crate) fn welcome(&mut self) {
        let hello = self.message();
        assert_eq!(hello.member().map(AsRef::as_ref), Some("Hello"));
        let welcome = Message::method_return(&hello)
            .and_then(|welcome| welcome.with_sender("org.freedesktop.DBus"))
            .and_then(|welcome| welcome.with_body(vec![UNIQUE.into()]))
            .expect("a welcome");
        self.send(&welcome);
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
    /// A fake bus, listening once this returns, that hands the one
    /// connection it accepts to `script`, on a thread of its own.
    pub(crate) fn serve(script: impl FnOnce(&mut Peer) + Send + 'static) -> Self {
        // Under the system's temporary directory: the client connects to
        // the socket by its path, which deep in a checkout is longer than a
        // socket's address holds (108 bytes). It is bound through the
        // directory's descriptor (§5d rule 31).
        let directory = tempfile::Builder::new()
            .prefix("atomos-dbus-fake-")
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

/// A descriptor of a file holding `contents`, at its start.
pub(crate) fn file(contents: &[u8]) -> OwnedFd {
    use std::io::Seek as _;
    let mut file = tempfile::tempfile().expect("a file");
    file.write_all(contents).expect("written");
    file.rewind().expect("rewound");
    file.into()
}

/// What the file of `descriptor` holds, from where it is.
pub(crate) fn contents(descriptor: OwnedFd) -> Vec<u8> {
    let mut contents = Vec::new();
    std::fs::File::from(descriptor)
        .read_to_end(&mut contents)
        .expect("read");
    contents
}

/// A pause no wait of the client's reaches: what a script waits in where
/// it is to answer nothing.
pub(crate) const SILENCE: Duration = Timeout::Answer.duration();
