// SPDX-License-Identifier: Apache-2.0

//! A daemon of the test's own making: one connection accepted on a socket
//! in a directory of its own, then whatever the test's script says -- the
//! handshake answered, a message read, an event sent, bytes no daemon
//! would send. What PipeWire's daemon never does is how the client's
//! refusals are reached; every message it sends is laid out as
//! `protocol.dox` documents it.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::time::Duration;

use atomos_pipewire::connection::Connection;
use atomos_pipewire::message::{self, Footer, Message};
use atomos_pipewire::pod::{Text, Value};
use atomos_pipewire::properties::Properties;
use atomos_testkit::timeout::Timeout;

/// The global of the client's own client, as the fake daemon tells it.
pub(crate) const OWN_CLIENT: u32 = 35;

/// The fake daemon's version, as its `Core::Info` says it.
pub(crate) const VERSION: &str = "1.4.2";

/// One connection to the fake daemon, from the daemon's side.
pub(crate) struct Peer {
    /// The socket.
    pub(crate) stream: UnixStream,
    /// What came and was not read as a message yet.
    incoming: Vec<u8>,
}

impl Peer {
    /// What the socket has now, at least a byte: none where the client
    /// closed it.
    fn read_some(&mut self) -> Vec<u8> {
        let mut chunk = vec![0_u8; 64 * 1024];
        let count = self.stream.read(&mut chunk).expect("read");
        chunk.truncate(count);
        chunk
    }

    /// The next message the client sent.
    pub(crate) fn message(&mut self) -> Message {
        self.next_message()
            .unwrap_or_else(|| panic!("the client closed the connection"))
    }

    /// The next message the client sent, or none once it closed the
    /// connection.
    pub(crate) fn next_message(&mut self) -> Option<Message> {
        loop {
            if self.incoming.len() >= message::HEADER {
                let second = u32::from_ne_bytes([
                    self.incoming[4],
                    self.incoming[5],
                    self.incoming[6],
                    self.incoming[7],
                ]);
                let length =
                    message::HEADER + usize::try_from(second & 0x00FF_FFFF).expect("24 bits");
                if self.incoming.len() >= length {
                    let bytes: Vec<u8> = self.incoming.drain(..length).collect();
                    return Some(
                        message::read(&bytes)
                            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    );
                }
            }
            let more = self.read_some();
            if more.is_empty() {
                return None;
            }
            self.incoming.extend(more);
        }
    }

    /// Whether the client closed the connection, everything it sent read.
    pub(crate) fn closed(&mut self) -> bool {
        self.incoming.is_empty() && self.read_some().is_empty()
    }

    /// `bytes` sent as they are.
    pub(crate) fn send_bytes(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("sent");
    }

    /// `message` sent.
    pub(crate) fn send(&mut self, message: &Message) {
        let bytes = message
            .encode()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        self.send_bytes(&bytes);
    }

    /// `message` sent with `descriptors` beside its first byte.
    pub(crate) fn send_with(&mut self, message: &Message, descriptors: &[BorrowedFd<'_>]) {
        let bytes = message
            .encode()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let sent = atomos_syscall::net::sendmsg(
            &self.stream,
            &bytes,
            descriptors,
            atomos_syscall::net::SendFlags::NOSIGNAL,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        self.send_bytes(&bytes[sent..]);
    }

    /// The client's next message read, held to be the method `opcode` of
    /// the object `id`: its fields.
    pub(crate) fn method(&mut self, id: u32, opcode: u8) -> Vec<Value> {
        let message = self.message();
        assert_eq!((message.id, message.opcode), (id, opcode), "{message:?}");
        match message.payload {
            Value::Struct(fields) => fields,
            other => panic!("a payload that is no struct: {other:?}"),
        }
    }

    /// The client's `Sync` read and its `Done` sent, with `footer`.
    pub(crate) fn synchronise(&mut self, footer: Footer) {
        let sync = self.method(0, 2);
        let mut done = event(0, 1, vec![Value::Int(0), sync[1].clone()]);
        done.footer = footer;
        self.send(&done);
    }

    /// The handshake answered as PipeWire's daemon answers it: the core's
    /// information, the client's own, the `Done` of no object and sequence
    /// 0 that PipeWire sends a client with no registry yet when a global is
    /// made (`global.c`), then `globals` from the registry, and the `Done`
    /// of the client's `Sync`.
    pub(crate) fn welcome(&mut self, globals: &[Message]) {
        assert_eq!(self.method(0, 1), vec![Value::Int(4)], "Hello, version 4");
        let properties = self.method(1, 2);
        assert!(matches!(properties.as_slice(), [Value::Struct(_)]));
        assert_eq!(
            self.method(0, 5),
            vec![Value::Int(3), Value::Int(2)],
            "GetRegistry, version 3, to proxy 2"
        );
        self.send(&core_info());
        self.send(&event(
            1,
            0,
            vec![
                Value::Int(word(OWN_CLIENT)),
                Value::Long(0),
                dictionary(&[]),
            ],
        ));
        self.send(&event(0, 1, vec![Value::Int(-1), Value::Int(0)]));
        for global in globals {
            self.send(global);
        }
        self.synchronise(Footer::default());
    }
}

/// The 32-bit `word` as the protocol's `Int`.
pub(crate) const fn word(word: u32) -> i32 {
    word.cast_signed()
}

/// `text` as a string's value.
pub(crate) fn string(text: &str) -> Value {
    Value::String(Text::new(text).expect("no zero"))
}

/// A dictionary of `items`, as `protocol.dox` lays one out.
pub(crate) fn dictionary(items: &[(&str, &str)]) -> Value {
    let mut fields = vec![Value::Int(i32::try_from(items.len()).expect("few"))];
    for (key, value) in items {
        fields.push(string(key));
        fields.push(string(value));
    }
    Value::Struct(fields)
}

/// The event `opcode` to the object `id`, of `fields`.
pub(crate) fn event(id: u32, opcode: u8, fields: Vec<Value>) -> Message {
    Message {
        id,
        opcode,
        sequence: 0,
        descriptors: 0,
        payload: Value::Struct(fields),
        footer: Footer::default(),
    }
}

/// `Core::Info`, the daemon of [`VERSION`].
pub(crate) fn core_info() -> Message {
    event(
        0,
        0,
        vec![
            Value::Int(0),
            Value::Int(1),
            string("person"),
            string("host"),
            string(VERSION),
            string("pipewire-0"),
            Value::Long(1),
            dictionary(&[("core.name", "pipewire-0")]),
        ],
    )
}

/// `Registry::Global` of the global `id` of `kind`, every permission its
/// client has, with `properties`.
pub(crate) fn global(id: u32, kind: &str, properties: &[(&str, &str)]) -> Message {
    event(
        2,
        0,
        vec![
            Value::Int(word(id)),
            Value::Int(0o710),
            string(kind),
            Value::Int(3),
            dictionary(properties),
        ],
    )
}

/// The globals a small graph has: the core, the client's own client,
/// another client and a node.
pub(crate) fn graph() -> Vec<Message> {
    vec![
        global(0, "PipeWire:Interface:Core", &[]),
        global(OWN_CLIENT, "PipeWire:Interface:Client", &[]),
        global(
            36,
            "PipeWire:Interface:Client",
            &[("application.name", "another")],
        ),
        global(
            31,
            "PipeWire:Interface:Node",
            &[("media.class", "Video/Source")],
        ),
    ]
}

/// `Core::Error` of the object `id` for the message of `sequence`, said
/// as `text`.
pub(crate) fn refusal_of(id: u32, sequence: u32, result: i32, text: &str) -> Message {
    event(
        0,
        3,
        vec![
            Value::Int(word(id)),
            Value::Int(word(sequence)),
            Value::Int(result),
            string(text),
        ],
    )
}

/// A fake daemon: where its socket is, and what its script ended with.
pub(crate) struct Fake {
    /// The directory of its socket, held open.
    directory: File,
    ended: mpsc::Receiver<std::thread::Result<()>>,
    _directory: atomos_testkit::shallow::Directory,
}

/// The name of the fake daemon's socket.
pub(crate) const SOCKET: &str = "pipewire-0";

impl Fake {
    /// A fake daemon, listening once this returns, that hands the one
    /// connection it accepts to `script`, on a thread of its own.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn serve(script: impl FnOnce(&mut Peer) + Send + 'static) -> Self {
        // A shallow directory (§5d rule 31): the listener binds its socket
        // by its path, which deep in a checkout's build directory is longer
        // than a socket's address holds. The client reaches it through the
        // directory's descriptor, as it reaches the daemon's.
        let directory = atomos_testkit::shallow::directory("pipewire-fake")
            .expect("a directory of the test's own");
        let listener = UnixListener::bind(directory.path().join(SOCKET)).expect("listening");
        let opened = File::open(directory.path()).expect("the directory, open");
        let (sender, ended) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (stream, _) = listener.accept().expect("a client");
                let mut peer = Peer {
                    stream,
                    incoming: Vec::new(),
                };
                script(&mut peer);
            }));
            let _ = sender.send(outcome);
        });
        Self {
            directory: opened,
            ended,
            _directory: directory,
        }
    }

    /// The directory of its socket.
    pub(crate) fn directory(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }

    /// A client of the fake, its handshake answered by the script.
    pub(crate) fn opened(&self) -> Connection {
        Connection::open(self.directory(), SOCKET, &Properties::new(), ANSWER)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Waits for the script's end, and fails the test where it failed.
    pub(crate) fn ended(self) {
        let outcome = self
            .ended
            .recv_timeout(Timeout::Answer.duration())
            .expect("the fake daemon's script ends");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }
}

/// How long the client is given where the fake answers within its own
/// script: an answer's timeout.
pub(crate) const ANSWER: Duration = Timeout::Answer.duration();
