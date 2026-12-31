// SPDX-License-Identifier: Apache-2.0

//! A machine's screen as QEMU's VNC server shows it: a client of RFB 3.8
//! (RFC 6143) on the server's Unix socket, one connection held for the
//! machine's life, which keeps the frame the server's updates draw and the
//! cursor it sends ([`Screen`]).
//!
//! The viewer takes the security type None, shares the desktop, and asks
//! for one pixel format -- 32 bits a pixel, its depth 24, little-endian,
//! true colour, red at bit 16, green at 8 and blue at 0 -- and for the
//! encodings Raw, `DesktopSize` and Cursor alone, so that every update is
//! read without a decoder; each message is read by [`wire`]'s pure reader.
//! An update is applied whole before anything reads the frame
//! ([`Framebuffer`]): a picture never holds half of one. A wait is a read
//! of the socket within a deadline, through `Uninterrupted` (CONTRIBUTING.md
//! §5d rule 38), never a pause.
//!
//! QEMU answers a request for the whole frame at its next refresh of the
//! display, with every pixel, and a request for what changed only once
//! something has; it keeps one request, into which a later one merges.
//!
//! Nothing here asserts.

mod frame;
pub mod wire;

use std::fmt;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;

use self::wire::{Malformed, Message, Short};
use crate::screen::Picture;
use crate::timeout::Timeout;

pub use self::frame::{Applied, Changed, Cursor, Framebuffer};

/// Why a machine's screen could not be read over its VNC server.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not be connected to, read or written.
    #[error("the VNC server's socket {}: {why}", socket.display())]
    Socket {
        /// The socket, as the viewer was given it.
        socket: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The server speaks another version of RFB than 3.8.
    #[error("the VNC server at {} speaks {said:?}, not RFB 3.8", socket.display())]
    Version {
        /// The socket.
        socket: PathBuf,
        /// The version it said, its twelve bytes.
        said: String,
    },
    /// The server offers no security type None.
    #[error(
        "the VNC server at {} offers the security types {offered:?}, and not None (1), the one \
         the viewer takes",
        socket.display()
    )]
    Unsecured {
        /// The socket.
        socket: PathBuf,
        /// The types it offers.
        offered: Vec<u8>,
    },
    /// The server refused the connection, and said why.
    #[error("the VNC server at {} refused the connection: {reason:?}", socket.display())]
    Refused {
        /// The socket.
        socket: PathBuf,
        /// What it said.
        reason: String,
    },
    /// The server sent what the viewer did not ask for, or what RFB does
    /// not allow.
    #[error(
        "the VNC server at {} sent what the viewer did not ask for, or RFB does not allow",
        socket.display()
    )]
    Malformed {
        /// The socket.
        socket: PathBuf,
        /// What it sent.
        #[source]
        why: Malformed,
    },
    /// The server closed the connection before its handshake ended.
    #[error(
        "the VNC server at {} closed the connection after {have} of the {wanted} bytes of {step}",
        socket.display()
    )]
    Unfinished {
        /// The socket.
        socket: PathBuf,
        /// The step of the handshake it closed in.
        step: &'static str,
        /// How many of its bytes there were.
        have: usize,
        /// How many it has.
        wanted: usize,
    },
    /// The server closed the connection after its handshake: between two
    /// messages, or in the middle of one -- where, said.
    #[error("the VNC server at {} closed the connection{}", socket.display(), cut(amid.as_ref()))]
    Closed {
        /// The socket.
        socket: PathBuf,
        /// Where a message it began ends; none where it began none.
        amid: Option<Short>,
    },
    /// The server sent nothing that answered within the time waited.
    #[error("the VNC server at {} sent no {waiting} within {patience:?}", socket.display())]
    Unanswered {
        /// The socket.
        socket: PathBuf,
        /// What was waited for.
        waiting: &'static str,
        /// How long.
        patience: Duration,
    },
}

/// Where a message ends that a server's connection closed in, for
/// [`Error::Closed`]'s message.
fn cut(amid: Option<&Short>) -> String {
    amid.map_or_else(String::new, |short| format!(" after {short}"))
}

/// A connection to a machine's VNC server, greeted, its pixel format and
/// encodings set: the frame its updates drew, and the cursor it sent.
#[derive(Debug)]
pub struct Screen {
    /// The connection.
    connection: Connection,
    /// The frame and the cursor.
    frame: Framebuffer,
    /// The desktop's name, as the server's `ServerInit` says it.
    name: String,
}

/// What reading a message waited for.
enum Event {
    /// An update, applied.
    Update(Applied),
    /// Any other message.
    Other,
}

impl Screen {
    /// Connect to the VNC server at `socket`, as this process reaches it,
    /// greet it within `patience`, and set the pixel format and the
    /// encodings. Connected once: the caller connects only after QEMU has
    /// answered QMP, when its socket listens.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket cannot be connected to, and what
    /// the handshake can fail with: another version, no security type None,
    /// a refusal, a desktop past [`wire::LARGEST_SIDE`], a connection
    /// closed, no answer within `patience`.
    pub fn connect(socket: &Path, patience: Duration) -> Result<Self, Error> {
        let stream = UnixStream::connect(socket).map_err(|why| Error::Socket {
            socket: socket.to_owned(),
            why,
        })?;
        Self::over(stream, socket, patience)
    }

    /// The viewer over `stream`, connected to the server at `socket`:
    /// greeted within `patience`, its pixel format and encodings set.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`].
    pub(crate) fn over(
        stream: UnixStream,
        socket: &Path,
        patience: Duration,
    ) -> Result<Self, Error> {
        let deadline = after(patience);
        let mut connection = Connection {
            socket: socket.to_owned(),
            stream: Uninterrupted::unbounded(stream),
            buffer: vec![0; CHUNK],
            start: 0,
            end: 0,
        };
        let waited = Waited { deadline, patience };
        let version = connection.taken(wire::VERSION.len(), waited, "the protocol version")?;
        if version != wire::VERSION {
            return Err(Error::Version {
                socket: socket.to_owned(),
                said: String::from_utf8_lossy(version).into_owned(),
            });
        }
        connection.send(&wire::VERSION)?;
        let [count] = connection.array(waited, "the count of security types")?;
        if count == 0 {
            let reason = connection.text(waited, "the reason of a refusal")?;
            return Err(Error::Refused {
                socket: socket.to_owned(),
                reason,
            });
        }
        let offered = connection
            .taken(usize::from(count), waited, "the security types")?
            .to_vec();
        if !offered.contains(&wire::NONE) {
            return Err(Error::Unsecured {
                socket: socket.to_owned(),
                offered,
            });
        }
        connection.send(&[wire::NONE])?;
        let result = connection.array(waited, "the security result")?;
        if u32::from_be_bytes(result) != 0 {
            let reason = connection.text(waited, "the reason of a refusal")?;
            return Err(Error::Refused {
                socket: socket.to_owned(),
                reason,
            });
        }
        // ClientInit: the desktop shared, as QEMU's other clients share it.
        connection.send(&[1])?;
        let size = connection.array::<4>(waited, "the frame's size")?;
        let frame = Framebuffer::new(
            u16::from_be_bytes([size[0], size[1]]),
            u16::from_be_bytes([size[2], size[3]]),
        )
        .map_err(|why| connection.malformed(why))?;
        let _format = connection.array::<16>(waited, "the server's pixel format")?;
        let name = connection.text(waited, "the desktop's name")?;
        connection.send(&wire::SET_PIXEL_FORMAT)?;
        connection.send(&wire::set_encodings())?;
        Ok(Self {
            connection,
            frame,
            name,
        })
    }

    /// The whole frame as the server shows it now: every pixel asked for,
    /// and messages read until an update whose Raw rectangles cover the
    /// whole frame -- of its size after any desktop size the server sent
    /// meanwhile -- is applied; asked again after each update that drew
    /// less, within `patience` for all of it.
    ///
    /// # Errors
    ///
    /// [`Error::Unanswered`] where no such update came within `patience`;
    /// [`Error::Malformed`], [`Error::Closed`] and [`Error::Socket`] for
    /// what the server sent, or a connection that failed.
    pub fn shown(&mut self, patience: Duration) -> Result<&Picture, Error> {
        let deadline = after(patience);
        self.request(false)?;
        loop {
            match self.next(deadline)? {
                None => {
                    return Err(Error::Unanswered {
                        socket: self.connection.socket.clone(),
                        waiting: "update of the whole frame",
                        patience,
                    });
                }
                Some(Event::Update(Applied { whole: true, .. })) => {
                    return Ok(self.frame.picture());
                }
                Some(Event::Update(Applied {
                    changed: Some(_), ..
                })) => self.request(false)?,
                Some(Event::Update(Applied { changed: None, .. }) | Event::Other) => {}
            }
        }
    }

    /// What the next update that carries pixels changed: what changed asked
    /// for, and messages read until an update with a Raw rectangle or a
    /// desktop size is applied -- an update of a cursor alone is applied
    /// and waited past -- or until `until` passes, which is none. A desktop
    /// size, which leaves the frame black, is followed by the frame of its
    /// size drawn whole ([`Self::shown`]) within a [`Timeout::Answer`]: what
    /// it changed is what the desktop size did, and [`Self::picture`] is
    /// never a frame the server did not draw.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`], [`Error::Closed`] and [`Error::Socket`] for
    /// what the server sent, or a connection that failed; after a desktop
    /// size, [`Error::Unanswered`] where the frame was not drawn whole.
    pub fn changed(&mut self, until: Instant) -> Result<Option<Changed>, Error> {
        self.request(true)?;
        loop {
            match self.next(Some(until))? {
                None => return Ok(None),
                Some(Event::Update(Applied {
                    changed: Some(changed),
                    resized: true,
                    ..
                })) => {
                    self.shown(Timeout::Answer.duration())?;
                    return Ok(Some(changed));
                }
                Some(Event::Update(Applied {
                    changed: Some(changed),
                    ..
                })) => return Ok(Some(changed)),
                Some(Event::Update(Applied { changed: None, .. }) | Event::Other) => {}
            }
        }
    }

    /// The frame as the updates applied last drew it.
    #[must_use]
    pub const fn picture(&self) -> &Picture {
        self.frame.picture()
    }

    /// The cursor the server sent last; none before one was sent, or after
    /// one of no pixels, which shows none.
    #[must_use]
    pub const fn cursor(&self) -> Option<&Cursor> {
        self.frame.cursor()
    }

    /// The desktop's name, as the server's `ServerInit` said it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A `FramebufferUpdateRequest` of the whole frame sent.
    fn request(&mut self, incremental: bool) -> Result<(), Error> {
        let (width, height) = self.frame.size();
        self.connection
            .send(&wire::update_request(incremental, width, height))
    }

    /// The next message read and taken in by `deadline`: an update applied
    /// to the frame; none where `deadline` passed before a whole message
    /// was there.
    fn next(&mut self, deadline: Option<Instant>) -> Result<Option<Event>, Error> {
        loop {
            let taken = match wire::read(self.connection.waiting()) {
                Ok(Some((message, length))) => {
                    let event = match message {
                        Message::Update(rectangles) => Event::Update(
                            self.frame
                                .apply(&rectangles)
                                .map_err(|why| self.connection.malformed(why))?,
                        ),
                        Message::Colours { .. } | Message::Bell | Message::CutText(_) => {
                            Event::Other
                        }
                    };
                    Some((event, length))
                }
                Ok(None) => None,
                Err(why) => return Err(self.connection.malformed(why)),
            };
            if let Some((event, length)) = taken {
                self.connection.start += length;
                return Ok(Some(event));
            }
            match self.connection.fill(deadline)? {
                Filled::More => {}
                Filled::Late => return Ok(None),
                Filled::Closed => {
                    return Err(Error::Closed {
                        socket: self.connection.socket.clone(),
                        amid: wire::short(self.connection.waiting()),
                    });
                }
            }
        }
    }
}

/// How much the buffer of a connection holds at first, and grows by at
/// least: a mebibyte, a few reads of a socket.
const CHUNK: usize = 1 << 20;

/// When a step of the handshake must have its bytes, and how long that was
/// from its start, for the error that says it did not.
#[derive(Debug, Clone, Copy)]
struct Waited {
    /// The moment; none for as long as it takes.
    deadline: Option<Instant>,
    /// How long from the start.
    patience: Duration,
}

/// What reading more of a connection came to.
enum Filled {
    /// More bytes are there.
    More,
    /// The deadline passed first.
    Late,
    /// The server closed the connection.
    Closed,
}

/// A connection to a VNC server: its socket, and what was read of it and
/// not taken yet -- `buffer[start..end]`.
struct Connection {
    /// The socket, as the viewer was given it.
    socket: PathBuf,
    /// The stream, each read and write within a deadline.
    stream: Uninterrupted<UnixStream>,
    /// Bytes read; those from `start` to `end` not taken yet.
    buffer: Vec<u8>,
    /// Where the bytes not taken yet begin.
    start: usize,
    /// Where they end.
    end: usize,
}

impl fmt::Debug for Connection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Connection")
            .field("socket", &self.socket)
            .field("waiting", &(self.end - self.start))
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// The bytes read and not taken yet.
    fn waiting(&self) -> &[u8] {
        &self.buffer[self.start..self.end]
    }

    /// More bytes read, as many as the socket has, within `deadline`.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket cannot be read.
    fn fill(&mut self, deadline: Option<Instant>) -> Result<Filled, Error> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        if self.end == self.buffer.len() {
            if self.start > 0 {
                self.buffer.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            } else {
                let grown = self.buffer.len().saturating_mul(2).max(CHUNK);
                self.buffer.resize(grown, 0);
            }
        }
        self.stream.set_deadline(deadline);
        match self.stream.read(&mut self.buffer[self.end..]) {
            Ok(0) => Ok(Filled::Closed),
            Ok(read) => {
                self.end += read;
                Ok(Filled::More)
            }
            Err(why) if why.kind() == ErrorKind::TimedOut => Ok(Filled::Late),
            Err(why) => Err(Error::Socket {
                socket: self.socket.clone(),
                why,
            }),
        }
    }

    /// The next `count` bytes of the handshake's `step`, taken.
    ///
    /// # Errors
    ///
    /// [`Error::Unanswered`] where they are not there by the deadline,
    /// [`Error::Unfinished`] where the server closes before, and
    /// [`Error::Socket`].
    fn taken(&mut self, count: usize, waited: Waited, step: &'static str) -> Result<&[u8], Error> {
        while self.end - self.start < count {
            match self.fill(waited.deadline)? {
                Filled::More => {}
                Filled::Late => {
                    return Err(Error::Unanswered {
                        socket: self.socket.clone(),
                        waiting: step,
                        patience: waited.patience,
                    });
                }
                Filled::Closed => {
                    return Err(Error::Unfinished {
                        socket: self.socket.clone(),
                        step,
                        have: self.end - self.start,
                        wanted: count,
                    });
                }
            }
        }
        let start = self.start;
        self.start += count;
        Ok(&self.buffer[start..start + count])
    }

    /// The next `N` bytes of the handshake's `step`, taken.
    ///
    /// # Errors
    ///
    /// As [`Self::taken`].
    fn array<const N: usize>(
        &mut self,
        waited: Waited,
        step: &'static str,
    ) -> Result<[u8; N], Error> {
        let taken = self.taken(N, waited, step)?;
        let mut array = [0; N];
        array.copy_from_slice(taken);
        Ok(array)
    }

    /// The next text of the handshake, its length first: a reason, or the
    /// desktop's name.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a text longer than [`wire::LONGEST_TEXT`],
    /// and as [`Self::taken`].
    fn text(&mut self, waited: Waited, step: &'static str) -> Result<String, Error> {
        let length = u32::from_be_bytes(self.array(waited, step)?);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if length > wire::LONGEST_TEXT {
            return Err(self.malformed(Malformed::Text { length }));
        }
        let text = self.taken(length, waited, step)?;
        Ok(String::from_utf8_lossy(text).into_owned())
    }

    /// `bytes` sent, within [`Timeout::Answer`]: a server that takes no
    /// request in that long has stopped reading.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where they cannot be.
    fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.stream.set_deadline(after(Timeout::Answer.duration()));
        self.stream.write_all(bytes).map_err(|why| Error::Socket {
            socket: self.socket.clone(),
            why,
        })
    }

    /// [`Error::Malformed`] of what the server sent.
    fn malformed(&self, why: Malformed) -> Error {
        Error::Malformed {
            socket: self.socket.clone(),
            why,
        }
    }
}

/// The moment `patience` from now; none where the clock reaches no such
/// moment, for as long as it takes.
fn after(patience: Duration) -> Option<Instant> {
    Instant::now().checked_add(patience)
}

#[cfg(test)]
pub(crate) mod tests;
