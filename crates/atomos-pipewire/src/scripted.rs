// SPDX-License-Identifier: Apache-2.0

//! A daemon of a test's own making, the one every crate's tests script
//! (`harness`, CONTRIBUTING §7; the review of the media policy, finding
//! 10: one, never a copy): one connection accepted on the caller's
//! listening socket, then whatever the test's script says -- the handshake
//! answered as PipeWire's daemon answers it, a message read, an event
//! sent, bytes no daemon would send. What PipeWire's daemon never does is
//! how the client's refusals are reached, and what a test cannot make the
//! real daemon do -- a camera's node made of a device a build machine does
//! not have -- is answered as the real daemon answers it; every message it
//! sends is laid out as `protocol.dox` documents it. Compiled under the
//! feature `harness`, which no program enables.

use std::io::{Read as _, Write as _};
use std::os::fd::BorrowedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::time::Duration;

use atomos_syscall::net::{SendFlags, sendmsg};

use crate::message::{self, Footer, Message};
use crate::pod::{Text, Value};

/// The global of the client's own client, as the scripted daemon tells it.
pub const OWN_CLIENT: u32 = 35;

/// The scripted daemon's version, as its `Core::Info` says it.
pub const VERSION: &str = "1.4.2";

/// One connection to the scripted daemon, from the daemon's side.
#[derive(Debug)]
pub struct Peer {
    /// The socket.
    stream: UnixStream,
    /// What came and was not read as a message yet.
    incoming: Vec<u8>,
}

impl Peer {
    /// The daemon's side of the connection `stream`.
    #[must_use]
    pub const fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            incoming: Vec::new(),
        }
    }

    /// The socket.
    #[must_use]
    pub const fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// What the socket has now, at least a byte: none where the client
    /// closed it.
    fn read_some(&mut self) -> Vec<u8> {
        let mut chunk = vec![0_u8; 64 * 1024];
        let read = self.stream.read(&mut chunk);
        let count = read.unwrap_or_else(|error| failed(&error));
        chunk.truncate(count);
        chunk
    }

    /// The next message the client sent.
    ///
    /// # Panics
    ///
    /// Where the client closed the connection first, or sent what is no
    /// message.
    pub fn message(&mut self) -> Message {
        loop {
            if self.incoming.len() >= message::HEADER {
                let second = u32::from_ne_bytes([
                    self.incoming[4],
                    self.incoming[5],
                    self.incoming[6],
                    self.incoming[7],
                ]);
                let length =
                    message::HEADER + usize::try_from(second & 0x00FF_FFFF).unwrap_or(usize::MAX);
                if self.incoming.len() >= length {
                    let bytes: Vec<u8> = self.incoming.drain(..length).collect();
                    return message::read(&bytes).unwrap_or_else(|error| failed(&error));
                }
            }
            let more = self.read_some();
            assert!(!more.is_empty(), "the client closed the connection");
            self.incoming.extend(more);
        }
    }

    /// Whether the client closed the connection, everything it sent read.
    ///
    /// # Panics
    ///
    /// Where the socket cannot be read.
    pub fn closed(&mut self) -> bool {
        self.incoming.is_empty() && self.read_some().is_empty()
    }

    /// Whether the client sent nothing that is not read yet, asked without
    /// waiting.
    ///
    /// # Panics
    ///
    /// Where the socket cannot be read.
    pub fn quiet(&mut self) -> bool {
        if !self.incoming.is_empty() {
            return false;
        }
        let mut probe = [0_u8; 1];
        let peeked = atomos_syscall::net::recv(
            &self.stream,
            &mut probe,
            atomos_syscall::net::RecvFlags::PEEK | atomos_syscall::net::RecvFlags::DONTWAIT,
        );
        match peeked {
            Ok((count, _)) => count == 0,
            Err(errno) => {
                assert_eq!(
                    errno,
                    atomos_syscall_process::Errno::AGAIN,
                    "{}",
                    atomos_error::said(&errno)
                );
                true
            }
        }
    }

    /// `bytes` sent as they are.
    ///
    /// # Panics
    ///
    /// Where they cannot be written.
    pub fn send_bytes(&mut self, bytes: &[u8]) {
        let written = self.stream.write_all(bytes);
        written.unwrap_or_else(|error| failed(&error));
    }

    /// `message` sent.
    ///
    /// # Panics
    ///
    /// Where it cannot be encoded or written.
    pub fn send(&mut self, message: &Message) {
        let bytes = message.encode().unwrap_or_else(|error| failed(&error));
        self.send_bytes(&bytes);
    }

    /// `message` sent with `descriptors` beside its first byte.
    ///
    /// # Panics
    ///
    /// Where it cannot be encoded or written.
    pub fn send_with(&mut self, message: &Message, descriptors: &[BorrowedFd<'_>]) {
        let bytes = message.encode().unwrap_or_else(|error| failed(&error));
        let sent = sendmsg(&self.stream, &bytes, descriptors, SendFlags::NOSIGNAL);
        let sent = sent.unwrap_or_else(|error| failed(&error));
        self.send_bytes(&bytes[sent..]);
    }

    /// The client's next message read, held to be the method `opcode` of
    /// the object `id`: its fields.
    ///
    /// # Panics
    ///
    /// Where it is another message, or its payload no struct.
    pub fn method(&mut self, id: u32, opcode: u8) -> Vec<Value> {
        let message = self.message();
        assert_eq!((message.id, message.opcode), (id, opcode), "{message:?}");
        match message.payload {
            Value::Struct(fields) => fields,
            other => panic!("a payload that is no struct: {other:?}"),
        }
    }

    /// The client's `Sync` read and its `Done` sent, with `footer`.
    ///
    /// # Panics
    ///
    /// Where the client's next message is no `Sync`.
    pub fn synchronise(&mut self, footer: Footer) {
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
    ///
    /// # Panics
    ///
    /// Where the client greets otherwise.
    pub fn welcome(&mut self, globals: &[Message]) {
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

/// A scripted daemon at work: the one connection it accepts handed to its
/// script on a thread of its own, and what the script ended with.
#[derive(Debug)]
pub struct Served {
    /// What the script ended with: nothing, or its panic.
    ended: mpsc::Receiver<std::thread::Result<()>>,
}

impl Served {
    /// The one connection `listener` accepts first handed to `script`, on a
    /// thread of its own.
    ///
    /// # Panics
    ///
    /// On that thread, where no connection is accepted or the script
    /// fails: [`Served::ended`] says it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own daemon accepts its own client (decision 0381)"
    )]
    pub fn serve(listener: UnixListener, script: impl FnOnce(&mut Peer) + Send + 'static) -> Self {
        let (sender, ended) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (stream, _) = listener.accept().unwrap_or_else(|error| failed(&error));
                script(&mut Peer::new(stream));
            }));
            let _ = sender.send(outcome);
        });
        Self { ended }
    }

    /// Waits for the script's end, `within` at most, and fails where it
    /// failed.
    ///
    /// # Panics
    ///
    /// With the script's own panic, or where it did not end in time.
    pub fn ended(self, within: Duration) {
        let ended = self.ended.recv_timeout(within);
        let outcome = ended.unwrap_or_else(|_| panic!("the scripted daemon's script did not end"));
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }
}

/// What a step of a script could not do, said whole: the script fails.
fn failed(error: &impl std::error::Error) -> ! {
    panic!("{}", atomos_error::said(error))
}

/// The 32-bit `word` as the protocol's `Int`.
#[must_use]
pub const fn word(word: u32) -> i32 {
    word.cast_signed()
}

/// `text` as a string's value; a text with a NUL, which no test writes, as
/// the empty one.
#[must_use]
pub fn string(text: &str) -> Value {
    Value::String(Text::new(text).unwrap_or_default())
}

/// A dictionary of `items`, as `protocol.dox` lays one out.
#[must_use]
pub fn dictionary(items: &[(&str, &str)]) -> Value {
    let mut fields = vec![Value::Int(i32::try_from(items.len()).unwrap_or(i32::MAX))];
    for (key, value) in items {
        fields.push(string(key));
        fields.push(string(value));
    }
    Value::Struct(fields)
}

/// The event `opcode` to the object `id`, of `fields`.
#[must_use]
pub const fn event(id: u32, opcode: u8, fields: Vec<Value>) -> Message {
    Message {
        id,
        opcode,
        sequence: 0,
        descriptors: 0,
        payload: Value::Struct(fields),
        footer: Footer { generation: None },
    }
}

/// `Core::Info`, the daemon of [`VERSION`].
#[must_use]
pub fn core_info() -> Message {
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
#[must_use]
pub fn global(id: u32, kind: &str, properties: &[(&str, &str)]) -> Message {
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

/// `Core::Error` of the object `id` for the message of `sequence`, said
/// as `text`.
#[must_use]
pub fn refusal_of(id: u32, sequence: u32, result: i32, text: &str) -> Message {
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

/// `Core::BoundProps`: the proxy `id` the client made is the global
/// `global`, of `properties` -- the daemon's answer to a `CreateObject`,
/// before the `Done` of the client's `Sync` after it.
#[must_use]
pub fn bound(id: u32, global: u32, properties: &[(&str, &str)]) -> Message {
    event(
        0,
        8,
        vec![
            Value::Int(word(id)),
            Value::Int(word(global)),
            dictionary(properties),
        ],
    )
}

/// `Core::RemoveId`: the daemon's word that the proxy `id` the client
/// destroyed is gone, and its id free again.
#[must_use]
pub fn removed(id: u32) -> Message {
    event(0, 4, vec![Value::Int(word(id))])
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use atomos_testkit::timeout::Timeout;

    use super::{Peer, Served, bound, dictionary, event, failed, removed, string, word};
    use crate::message::{self, Message};
    use crate::pod::Value;

    /// The daemon's side and the client's of a connection of their own.
    fn connected() -> (Peer, UnixStream) {
        let (daemon, client) = UnixStream::pair().expect("a pair of sockets");
        (Peer::new(daemon), client)
    }

    /// `message` as the client writes it.
    fn written(client: &mut UnixStream, message: &Message) {
        let bytes = message.encode().expect("a short message");
        std::io::Write::write_all(client, &bytes).expect("written");
    }

    /// Verifies: REQ-PIPEWIRE-4. Technique: state-transition, nothing sent,
    /// a message sent and read, the client gone. Oracle: observation.
    #[test]
    fn a_peer_is_quiet_until_the_client_sends_and_closed_once_it_goes() {
        let (mut peer, mut client) = connected();
        assert!(peer.quiet());
        written(
            &mut client,
            &event(0, 2, vec![Value::Int(0), Value::Int(7)]),
        );
        assert!(!peer.quiet());
        assert_eq!(peer.method(0, 2), vec![Value::Int(0), Value::Int(7)]);
        assert!(peer.quiet());
        drop(client);
        assert!(peer.quiet(), "a client gone has nothing more to read");
        assert!(peer.closed());
    }

    /// Verifies: REQ-PIPEWIRE-4. Technique: partition, a message read past
    /// the next one. Oracle: observation.
    #[test]
    fn a_peer_holding_part_of_a_message_is_not_quiet() {
        let (mut peer, mut client) = connected();
        let one = event(0, 2, vec![Value::Int(0), Value::Int(1)]);
        let two = event(0, 2, vec![Value::Int(0), Value::Int(2)]);
        let mut bytes = one.encode().expect("a short message");
        bytes.extend(two.encode().expect("a short message"));
        std::io::Write::write_all(&mut client, &bytes).expect("written");
        assert_eq!(peer.method(0, 2)[1], Value::Int(1));
        assert!(!peer.quiet(), "the second message is read and not taken");
    }

    /// Verifies: REQ-PIPEWIRE-4. Technique: fault-injection, a payload that
    /// is no struct. Oracle: specification, `protocol.dox`.
    #[test]
    #[should_panic(expected = "a payload that is no struct")]
    fn a_method_whose_payload_is_no_struct_fails_the_script() {
        let (mut peer, mut client) = connected();
        let mut odd = event(0, 2, Vec::new());
        odd.payload = Value::Int(1);
        written(&mut client, &odd);
        peer.method(0, 2);
    }

    /// Verifies: REQ-PIPEWIRE-10. Technique: specification-based, the
    /// daemon's answers to an object made and destroyed. Oracle:
    /// specification, `protocol.dox`'s `Core::BoundProps` and
    /// `Core::RemoveId`.
    #[test]
    fn a_made_object_is_answered_by_its_global_and_its_id_given_back() {
        let said = message::read(
            &bound(3, 51, &[("node.name", "camera")])
                .encode()
                .expect("short"),
        )
        .expect("a message");
        assert_eq!((said.id, said.opcode), (0, 8));
        assert_eq!(
            said.payload,
            Value::Struct(vec![
                Value::Int(3),
                Value::Int(51),
                dictionary(&[("node.name", "camera")])
            ])
        );
        assert_eq!(removed(3).payload, Value::Struct(vec![Value::Int(word(3))]));
        assert_eq!(removed(3).opcode, 4);
        // A text with a NUL, which no protocol's string holds, is the empty
        // one.
        assert_eq!(string("a\0b"), Value::String(crate::pod::Text::default()));
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: fault-injection, a script that
    /// fails. Oracle: observation, its panic carried to the test.
    #[test]
    #[should_panic(expected = "the script's own failure")]
    fn a_script_that_fails_fails_the_test_that_waits_for_it() {
        let directory =
            atomos_testkit::shallow::directory("pipewire-scripted").expect("a directory");
        let place = directory.path().join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&place).expect("listening");
        let served = Served::serve(listener, |_| panic!("the script's own failure"));
        let _client = UnixStream::connect(&place).expect("connected");
        served.ended(Timeout::Answer.duration());
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: fault-injection, a step that
    /// fails. Oracle: observation, the failure said whole.
    #[test]
    #[should_panic(expected = "the step's own cause")]
    fn a_step_that_fails_says_why() {
        failed(&std::io::Error::other("the step's own cause"));
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: boundary, a script still at work
    /// when its end is waited for no time at all. Oracle: observation.
    #[test]
    #[should_panic(expected = "the scripted daemon's script did not end")]
    fn a_script_that_does_not_end_in_time_fails_the_test() {
        let directory =
            atomos_testkit::shallow::directory("pipewire-scripted").expect("a directory");
        let place = directory.path().join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&place).expect("listening");
        let served = Served::serve(listener, |peer| {
            peer.closed();
        });
        let _client = UnixStream::connect(&place).expect("connected");
        served.ended(std::time::Duration::ZERO);
    }
}
