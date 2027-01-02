// SPDX-License-Identifier: GPL-3.0-or-later

//! The `PulseAudio` native protocol on GLib's main loop: a connection to
//! PipeWire's `PulseAudio` server over GIO (decision 0241), its packets
//! written and read by `atomos_pulseaudio`. GIO's own
//! asynchronous reads keep the main thread free (the rulebook, R12.1).
//!
//! A packet the server sends is bounded by its descriptor before it is
//! read ([`pulse::LIMIT`]). What the client sends goes through one queue
//! with one writer, as a GIO stream takes one write at a time; a volume
//! not yet written gives way to a later one of the same device, so that a
//! scale moved quickly asks the server for where it stopped, not for every
//! step on the way.
//!
//! The page's own streams -- its meters' peaks and the speaker test's
//! sound -- go over the same connection: what the server sends on a
//! stream's channel is read as that stream's audio ([`Incoming::Audio`]),
//! and the test's sound is queued behind the requests before it
//! ([`Writer::write`]).
//!
//! Every request is answered within a deadline: the writer keeps when
//! each request still unanswered was sent, and the connection's watchdog
//! ends the reading half once the oldest of them has waited longer, so
//! that a server that stops answering after it opened -- hung, or stopped
//! -- is said as one that does not answer (decision 0217), and the
//! person's changes are not left in the socket's buffer unsaid. A request
//! whose answer waits on PipeWire's graph rather than on the server is held
//! to the Sound page's own bound instead (`held_to_the_deadline`,
//! `feeds::sound`): a stream's opening, answered once the session manager
//! has linked the stream to a device and its format is set, and a drain,
//! answered once the sound has played -- so that a session manager that
//! hangs is said as a stream that could not start, not as a server that
//! does not answer.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_pulseaudio::{self as pulse, DESCRIPTOR, Direction, Packet, Request};
use gio::prelude::*;

atomos_error::error! {
    /// Why the server could not be spoken to.
    #[derive(Debug)]
    pub enum Error {
        /// The socket could not be reached, read or written.
        #[error("the sound server's socket failed")]
        Socket(#[source] glib::Error),
        /// The server ended the connection.
        #[error("the sound server ended the connection")]
        Ended,
        /// What came breaks the protocol.
        #[error("the sound server's packet breaks the protocol")]
        Protocol(#[from] pulse::Error),
        /// The server answered a command with an error.
        #[error("the sound server answered error {0}")]
        Failed(u32),
        /// A reply to another command than the one waited for.
        #[error("the sound server answered tag {0}, not the command waited for")]
        Unexpected(u32),
        /// The server did not answer within the deadline.
        #[error("the sound server did not answer within {0:?}")]
        Silent(std::time::Duration),
        /// More requests waited than [`QUEUE`]: a server that does not read
        /// what it is sent.
        #[error("more than {0} requests waited for the sound server to read them")]
        Flooded(usize),
    }
}

impl Error {
    /// Whether the server refused this client.
    #[must_use]
    pub fn denied(&self) -> bool {
        matches!(self, Self::Failed(pulse::ACCESS))
    }
}

/// What the server sent: a packet on the commands' channel, or a stream's
/// audio on its own.
#[derive(Debug)]
pub enum Incoming {
    /// A packet of the commands.
    Packet(Packet),
    /// Audio of the stream of `channel`.
    Audio {
        /// The stream's channel.
        channel: u32,
        /// Its samples.
        samples: Vec<u8>,
    },
}

/// What a volume request sets the volume of.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Levelled {
    /// The device of a direction named.
    Device(Direction, String),
    /// An application's stream of a direction, by its index.
    Stream(Direction, u32),
}

/// What the queue holds: a packet, its tag, and what its volume sets,
/// where it sets one.
#[derive(Debug)]
struct Queued {
    /// The device or stream whose volume it sets, where it sets one.
    volume: Option<Levelled>,
    /// Its tag.
    tag: u32,
    /// The packet.
    packet: Vec<u8>,
}

/// The most requests that wait to be written: the page asks the state three
/// requests at a time, a person a few more; a server that reads none of
/// them while it answers ends the connection here, before the queue grows
/// without end.
pub const QUEUE: usize = 64;

/// Whether the answer to `request` says whether the server is there: not
/// where it waits on PipeWire's graph -- a stream's opening, which the
/// server answers once a session manager has linked the stream and its
/// format is set, and a drain, which it answers once the sound has played
/// -- which a server that answers all else may hold back for as long as
/// no device takes the stream. Those the page holds to a bound of its own
/// (`feeds::sound`'s `bounding`).
fn held_to_the_deadline(request: &Request) -> bool {
    !matches!(
        request,
        Request::Peaks { .. } | Request::Playback { .. } | Request::Drain(_)
    )
}

/// The writing half: one queue, one writer.
#[derive(Debug)]
pub struct Writer {
    /// The connection's output.
    output: gio::OutputStream,
    /// What waits to be written.
    queue: RefCell<VecDeque<Queued>>,
    /// Whether the writer is writing.
    writing: Cell<bool>,
    /// The next command's tag.
    tag: Cell<u32>,
    /// Whether more than [`QUEUE`] requests waited.
    flooded: Cell<bool>,
    /// When each request not yet answered was sent, by its tag.
    unanswered: RefCell<BTreeMap<u32, Instant>>,
}

impl Writer {
    /// A writer of `output`, its first tag 0.
    pub(crate) fn new(output: gio::OutputStream) -> Self {
        Self {
            output,
            queue: RefCell::default(),
            writing: Cell::new(false),
            tag: Cell::new(0),
            flooded: Cell::new(false),
            unanswered: RefCell::default(),
        }
    }

    /// When the request waiting longest for its answer was sent; none
    /// where every request is answered.
    fn oldest(&self) -> Option<Instant> {
        self.unanswered.borrow().values().min().copied()
    }

    /// The request of `tag` answered.
    fn answered(&self, tag: u32) {
        self.unanswered.borrow_mut().remove(&tag);
    }

    /// Whether the connection may go on: not where more than [`QUEUE`]
    /// requests waited, which ends it.
    ///
    /// # Errors
    ///
    /// [`Error::Flooded`] where they did.
    pub fn writable(&self) -> Result<(), Error> {
        if self.flooded.get() {
            return Err(Error::Flooded(QUEUE));
        }
        Ok(())
    }

    /// Sends `request`, and returns its tag. A volume of the device or
    /// stream whose volume the last packet still waiting sets replaces
    /// that packet and keeps its tag, so that a scale moved quickly sends
    /// its last step alone; nothing queued after another request is
    /// replaced, so that the server takes the requests in the order they
    /// were made.
    pub fn send(self: &Rc<Self>, request: &Request) -> u32 {
        let volume = match request {
            Request::Volume(direction, name, _) => Some(Levelled::Device(*direction, name.clone())),
            Request::StreamVolume(direction, index, _) => {
                Some(Levelled::Stream(*direction, *index))
            }
            _ => None,
        };
        let tag = {
            let mut queue = self.queue.borrow_mut();
            if let Some(last) = queue.back_mut()
                && volume.is_some()
                && last.volume == volume
            {
                last.packet = pulse::packet(request, last.tag);
                last.tag
            } else {
                let tag = self.tag.get();
                self.tag.set(tag.wrapping_add(1) % pulse::INVALID);
                if held_to_the_deadline(request) {
                    self.unanswered.borrow_mut().insert(tag, Instant::now());
                }
                queue.push_back(Queued {
                    volume,
                    tag,
                    packet: pulse::packet(request, tag),
                });
                if queue.len() > QUEUE {
                    queue.clear();
                    self.flooded.set(true);
                }
                tag
            }
        };
        if !self.writing.replace(true) {
            glib::spawn_future_local(Rc::clone(self).written());
        }
        tag
    }

    /// Writes `frame`, a stream's audio, after what is queued: it answers no
    /// request and is never replaced. More than [`QUEUE`] frames and
    /// requests waiting end the connection, as requests alone do.
    pub fn write(self: &Rc<Self>, frame: Vec<u8>) {
        {
            let mut queue = self.queue.borrow_mut();
            queue.push_back(Queued {
                volume: None,
                tag: pulse::INVALID,
                packet: frame,
            });
            if queue.len() > QUEUE {
                queue.clear();
                self.flooded.set(true);
            }
        }
        if !self.writing.replace(true) {
            glib::spawn_future_local(Rc::clone(self).written());
        }
    }

    /// Writes what is queued, until the queue is empty. A write that fails
    /// ends the connection, which its reading half says; the packets after
    /// it fail the same way.
    async fn written(self: Rc<Self>) {
        loop {
            let next = self.queue.borrow_mut().pop_front();
            let Some(queued) = next else { break };
            let _ = self
                .output
                .write_all_future(queued.packet, glib::Priority::DEFAULT)
                .await;
        }
        self.writing.set(false);
    }
}

/// A connection to the server.
#[derive(Debug)]
pub struct Connection {
    /// The socket's stream, kept open while it is read.
    stream: gio::SocketConnection,
    /// The writing half.
    writer: Rc<Writer>,
    /// How long a request waits for its answer.
    deadline: Duration,
    /// Whether the watchdog found a request unanswered past the deadline.
    silent: Rc<Cell<bool>>,
    /// The watchdog, once the connection is open; ended with the
    /// connection.
    watchdog: Option<glib::JoinHandle<()>>,
    /// The index the server gave this client as it named itself, once it
    /// has.
    client: Option<u32>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(watchdog) = self.watchdog.take() {
            watchdog.abort();
        }
    }
}

/// Watches `writer`'s requests: where the oldest unanswered one has waited
/// `deadline`, says so in `silent` and shuts `socket`'s reading half, which
/// ends the read in progress. It looks again at the oldest one's deadline,
/// or a deadline after it last looked where none waits.
async fn watched(
    writer: Rc<Writer>,
    socket: gio::Socket,
    deadline: Duration,
    silent: Rc<Cell<bool>>,
) {
    loop {
        let wait = writer.oldest().map_or(deadline, |sent| {
            (sent + deadline).saturating_duration_since(Instant::now())
        });
        if wait.is_zero() {
            silent.set(true);
            // A socket shut for reading reads its end at once, which the
            // connection says as the silence it is; were it already shut,
            // the read ends the same way.
            let _ = socket.shutdown(true, false);
            return;
        }
        glib::timeout_future(wait).await;
    }
}

impl Connection {
    /// A connection to the socket at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket cannot be reached.
    pub async fn open(path: &Path, deadline: Duration) -> Result<Self, Error> {
        let address = gio::UnixSocketAddress::new(path);
        let stream = gio::SocketClient::new()
            .connect_future(&address)
            .await
            .map_err(Error::Socket)?;
        let writer = Rc::new(Writer::new(stream.output_stream()));
        Ok(Self {
            stream,
            writer,
            deadline,
            silent: Rc::default(),
            watchdog: None,
            client: None,
        })
    }

    /// The index the server gave this client as it named itself
    /// ([`Self::opened`]): the client its streams are listed of.
    #[must_use]
    pub const fn client(&self) -> Option<u32> {
        self.client
    }

    /// Every request answered within the deadline from now on, or the
    /// connection ended as silent.
    fn watch(&mut self) {
        self.watchdog = Some(glib::spawn_future_local(watched(
            Rc::clone(&self.writer),
            self.stream.socket(),
            self.deadline,
            Rc::clone(&self.silent),
        )));
    }

    /// The writing half, which outlives a read.
    #[must_use]
    pub fn writer(&self) -> Rc<Writer> {
        Rc::clone(&self.writer)
    }

    /// `buffer` filled whole from the server, read below the priority of
    /// the window's drawing, so that a server that never stops sending
    /// cannot hold the window.
    async fn filled<B: AsMut<[u8]> + Send + 'static>(&self, mut buffer: B) -> Result<B, Error> {
        let count = buffer.as_mut().len();
        let (read, filled, _) = self
            .stream
            .input_stream()
            .read_all_future(buffer, glib::Priority::DEFAULT_IDLE)
            .await
            .map_err(|(_, error)| Error::Socket(error))?;
        if filled < count {
            return Err(Error::Ended);
        }
        Ok(read)
    }

    /// The next packet the server sends.
    ///
    /// # Errors
    ///
    /// [`Error::Silent`] where a request was not answered within the
    /// deadline, and [`Error`] where none came whole, or it breaks the
    /// protocol.
    pub async fn receive(&self) -> Result<Incoming, Error> {
        self.writer.writable()?;
        let incoming = self.incoming().await;
        if self.silent.get() {
            return Err(Error::Silent(self.deadline));
        }
        let incoming = incoming?;
        if let Incoming::Packet(Packet::Reply { tag, .. } | Packet::Failed { tag, .. }) = &incoming
        {
            self.writer.answered(*tag);
        }
        Ok(incoming)
    }

    /// The next frame read whole: a packet, or a stream's audio.
    async fn incoming(&self) -> Result<Incoming, Error> {
        let descriptor = self.filled([0; DESCRIPTOR]).await?;
        let frame = pulse::frame(&descriptor)?;
        let payload = self.filled(vec![0; frame.length]).await?;
        if pulse::streams::commands(frame.channel) {
            Ok(Incoming::Packet(pulse::read(&payload)?))
        } else {
            Ok(Incoming::Audio {
                channel: frame.channel,
                samples: payload,
            })
        }
    }

    /// `request` sent, and the values of its reply, passing over what the
    /// server sends between -- the events it says before the reply.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the server answers with an error, and
    /// [`Error`] where it answers nothing readable.
    pub async fn asked(&self, request: &Request) -> Result<Vec<u8>, Error> {
        let tag = self.writer.send(request);
        loop {
            let Incoming::Packet(packet) = self.receive().await? else {
                continue;
            };
            match packet {
                Packet::Reply {
                    tag: replied,
                    values,
                } if replied == tag => return Ok(values),
                Packet::Failed { tag: replied, code } if replied == tag => {
                    return Err(Error::Failed(code));
                }
                Packet::Reply { tag: other, .. } | Packet::Failed { tag: other, .. } => {
                    return Err(Error::Unexpected(other));
                }
                Packet::Event
                | Packet::Request { .. }
                | Packet::Killed { .. }
                | Packet::Other(_) => {}
            }
        }
    }

    /// The connection authenticated, named `name` and subscribed to
    /// `events`, within `deadline`; each request after it answered within
    /// `deadline` too.
    ///
    /// # Errors
    ///
    /// [`Error`] where the server refuses, breaks the protocol or does not
    /// answer in time.
    pub async fn opened(
        path: &Path,
        name: &str,
        identifier: &str,
        events: pulse::Events,
        deadline: Duration,
    ) -> Result<Self, Error> {
        let opening = async {
            let mut connection = Self::open(path, deadline).await?;
            pulse::version(&connection.asked(&Request::Authenticate).await?)?;
            let mut properties = std::collections::BTreeMap::new();
            properties.insert(String::from("application.name"), name.to_owned());
            properties.insert(String::from("application.id"), identifier.to_owned());
            connection.client = Some(pulse::named(
                &connection.asked(&Request::Name(properties)).await?,
            )?);
            let subscribed = Request::Subscribe(events);
            pulse::acknowledged(&connection.asked(&subscribed).await?)?;
            Ok::<_, Error>(connection)
        };
        let mut connection = glib::future_with_timeout(deadline, opening)
            .await
            .map_err(|_| Error::Silent(deadline))??;
        connection.watch();
        Ok(connection)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::rc::Rc;

    use atomos_pulseaudio::{self as pulse, DESCRIPTOR, Direction, Request};
    use atomos_testkit::timeout::Timeout;
    use gio::prelude::*;

    use super::{Connection, Error, QUEUE, Writer};

    #[test]
    fn a_waiting_volume_is_replaced_only_where_it_is_the_last_request() {
        let context = glib::MainContext::new();
        let acquired = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        context
            .with_thread_default(|| {
                let output = gio::MemoryOutputStream::new_resizable();
                let writer = Rc::new(Writer::new(output.clone().upcast()));
                let volume = |percent: u32| {
                    Request::Volume(Direction::Output, String::from("speakers"), vec![percent])
                };
                let mute = Request::Mute(Direction::Output, String::from("speakers"), true);
                assert_eq!(writer.send(&volume(1)), 0);
                assert_eq!(writer.send(&volume(2)), 0, "the step before replaced");
                assert_eq!(writer.send(&mute), 1);
                assert_eq!(writer.send(&volume(3)), 2, "not before the muting");
                assert_eq!(writer.send(&volume(4)), 2);
                // An application's stream alike, by its index; another
                // stream's volume is no step of it.
                let stream = |index: u32, percent: u32| {
                    Request::StreamVolume(Direction::Output, index, vec![percent])
                };
                assert_eq!(writer.send(&stream(7, 1)), 3);
                assert_eq!(writer.send(&stream(7, 2)), 3);
                assert_eq!(writer.send(&stream(8, 3)), 4);
                while context.iteration(false) {}
                let mut expected = pulse::packet(&volume(2), 0);
                expected.extend(pulse::packet(&mute, 1));
                expected.extend(pulse::packet(&volume(4), 2));
                expected.extend(pulse::packet(&stream(7, 2), 3));
                expected.extend(pulse::packet(&stream(8, 3), 4));
                output
                    .close(None::<&gio::Cancellable>)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                assert_eq!(output.steal_as_bytes().to_vec(), expected);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(acquired);
    }

    #[test]
    fn a_server_that_reads_nothing_ends_the_connection_past_the_queue() {
        let context = glib::MainContext::new();
        let acquired = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        context
            .with_thread_default(|| {
                let output = gio::MemoryOutputStream::new_resizable();
                let writer = Rc::new(Writer::new(output.upcast()));
                for _ in 0..QUEUE {
                    writer.send(&Request::Server);
                }
                assert!(writer.writable().is_ok(), "as many as wait may");
                writer.send(&Request::Server);
                assert!(matches!(writer.writable(), Err(Error::Flooded(QUEUE))));
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(acquired);
    }

    #[test]
    fn a_stream_s_audio_is_written_as_it_comes_and_too_much_of_it_ends_the_connection() {
        let context = glib::MainContext::new();
        let acquired = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        context
            .with_thread_default(|| {
                // A frame on a writer with nothing to write is written.
                let output = gio::MemoryOutputStream::new_resizable();
                let writer = Rc::new(Writer::new(output.clone().upcast()));
                writer.write(pulse::streams::data(1, &[1, 2, 3, 4]));
                while context.iteration(false) {}
                output
                    .close(None::<&gio::Cancellable>)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                assert_eq!(
                    output.steal_as_bytes().to_vec(),
                    pulse::streams::data(1, &[1, 2, 3, 4])
                );
                // Frames past the queue end the connection, as requests do.
                let writer = Rc::new(Writer::new(
                    gio::MemoryOutputStream::new_resizable().upcast(),
                ));
                for _ in 0..QUEUE {
                    writer.write(pulse::streams::data(1, &[0; 4]));
                }
                assert!(writer.writable().is_ok(), "as many as wait may");
                writer.write(pulse::streams::data(1, &[0; 4]));
                assert!(matches!(writer.writable(), Err(Error::Flooded(QUEUE))));
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(acquired);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_reply_is_found_past_the_audio_of_a_stream_that_comes_before_it() {
        // Oracle: the protocol's frames (`pstream.c`): a descriptor of the
        // length, the channel -- all ones for a command -- and three words
        // of nothing here; a reply's payload is its command, its tag and
        // its values, each a tag-struct's `L` and a big-endian word.
        // The kit's directory (§5d rule 31), whose path is short wherever
        // it lies, as the connection reaches the socket by its path.
        let directory = atomos_testkit::shallow::directory("settings")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener
                .accept()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut descriptor = [0; DESCRIPTOR];
            stream
                .read_exact(&mut descriptor)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let frame = pulse::frame(&descriptor)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut request = vec![0; frame.length];
            stream
                .read_exact(&mut request)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            // A command's frame is an audio frame's on the commands'
            // channel.
            let mut reply = vec![b'L'];
            reply.extend(pulse::command::REPLY.to_be_bytes());
            reply.extend([b'L', 0, 0, 0, 0, b'L', 0, 0, 0, 7]);
            stream
                .write_all(&pulse::streams::data(3, &[1, 2, 3, 4]))
                .and_then(|()| stream.write_all(&pulse::streams::data(pulse::INVALID, &reply)))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            [descriptor.to_vec(), request].concat()
        });
        let replied = glib::MainContext::new().block_on(async {
            let connection = Connection::open(&path, Timeout::Answer.duration()).await?;
            connection.asked(&Request::Server).await
        });
        // Judged before the server is waited for, which a connection never
        // made leaves waiting.
        match replied {
            Ok(values) => assert_eq!(values, [b'L', 0, 0, 0, 7]),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
        let request = server
            .join()
            .unwrap_or_else(|_| panic!("the test's server panicked"));
        assert_eq!(request, pulse::packet(&Request::Server, 0));
    }

    #[test]
    fn a_stream_s_opening_and_drain_are_not_held_to_the_deadline() {
        let context = glib::MainContext::new();
        let acquired = context
            .acquire()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        context
            .with_thread_default(|| {
                let output = gio::MemoryOutputStream::new_resizable();
                let writer = Rc::new(Writer::new(output.upcast()));
                writer.send(&Request::Peaks {
                    direction: Direction::Input,
                    device: String::from("microphone"),
                    application: String::from("test"),
                });
                writer.send(&Request::Playback {
                    sink: String::from("speakers"),
                    position: pulse::channels::Position::FRONT_LEFT,
                    rate: 48_000,
                    bytes: 4,
                    application: String::from("test"),
                });
                writer.send(&Request::Drain(1));
                assert_eq!(writer.oldest(), None);
                writer.write(pulse::streams::data(1, &[0; 4]));
                assert_eq!(writer.oldest(), None, "audio answers nothing");
                writer.send(&Request::Close(Direction::Output, 1));
                assert!(writer.oldest().is_some(), "a close is answered at once");
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        drop(acquired);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_server_whose_answer_to_the_name_is_no_index_is_not_connected_to() {
        // Requirement: decision 0241, a connection made only to a server
        // that speaks the protocol. Technique: error guessing, a reply to
        // the name without the client's index. Oracle: the protocol's
        // frames (`pstream.c`) and `PA_COMMAND_SET_CLIENT_NAME`'s reply, an
        // index (`pulse/context.c`), as the test above writes them.
        let directory = atomos_testkit::shallow::directory("settings")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener
                .accept()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut asked = Vec::new();
            // The authentication answered with the version, the name with
            // nothing.
            for (tag, values) in [(0_u32, vec![b'L', 0, 0, 0, 35]), (1, Vec::new())] {
                let mut descriptor = [0; DESCRIPTOR];
                stream
                    .read_exact(&mut descriptor)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let frame = pulse::frame(&descriptor)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let mut request = vec![0; frame.length];
                stream
                    .read_exact(&mut request)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                asked.push([descriptor.to_vec(), request].concat());
                let mut reply = vec![b'L'];
                reply.extend(pulse::command::REPLY.to_be_bytes());
                reply.push(b'L');
                reply.extend(tag.to_be_bytes());
                reply.extend(values);
                stream
                    .write_all(&pulse::streams::data(pulse::INVALID, &reply))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
            asked
        });
        let opened = glib::MainContext::new().block_on(Connection::opened(
            &path,
            "test",
            "de.ts13.atomos.Test",
            pulse::Events::DEVICES,
            Timeout::Answer.duration(),
        ));
        // Judged before the server is waited for, which a connection never
        // made leaves waiting.
        match opened {
            Err(Error::Protocol(_)) => {}
            Err(error) => panic!("{}", atomos_error::said(&error)),
            Ok(_) => panic!("a connection made though the name was answered with no index"),
        }
        let asked = server
            .join()
            .unwrap_or_else(|_| panic!("the test's server panicked"));
        let properties = std::collections::BTreeMap::from([
            (String::from("application.name"), String::from("test")),
            (
                String::from("application.id"),
                String::from("de.ts13.atomos.Test"),
            ),
        ]);
        assert_eq!(
            asked,
            [
                pulse::packet(&Request::Authenticate, 0),
                pulse::packet(&Request::Name(properties), 1),
            ]
        );
    }
}
