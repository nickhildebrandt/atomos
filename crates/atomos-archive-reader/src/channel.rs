// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader's end of its channel: the one framed channel of the
//! desktop's helpers (`atomos_confinement::channel`, decision 0350), each
//! request read as one message of [`Requests`] -- one that breaks the
//! channel or does not read ends the work, as the engine never sends one
//! --, and the answers gathered into messages of
//! as many as fit -- written once the next would not fit, at each answer
//! of progress, and before the reader waits for the next request -- and
//! the archive's bytes read counted, so that a reader at work says so at
//! least every [`PROGRESS_EVERY`] bytes of them: what keeps it inside the
//! engine's deadline of no progress, however long a stretch it skips.
//!
//! An entry's data is read straight into the message that carries it, and
//! written from there: on its way to the engine it is copied by the
//! kernel alone (measurement 0195).

use std::cell::{Cell, RefCell};
use std::io::{self, Read, Seek, SeekFrom};

use atomos_archive_manager_model::protocol::{
    Answer, DATA, MAXIMUM_DATA, MAXIMUM_MESSAGE, Request, Requests,
};
use atomos_confinement::channel::{self, Fault};

/// The bytes of the archive read between two answers of progress at most.
pub const PROGRESS_EVERY: u64 = 1 << 20;

/// The bytes decoded between two answers of progress at most: a stream
/// that decodes much from little -- a megabyte of bzip2 can hold a
/// terabyte of zeros -- keeps its reader inside the deadline as it works,
/// though it reads next to nothing of the archive. Even bzip2, the
/// slowest decoder, gives this many in well under a second.
pub(crate) const DECODED_EVERY: u64 = 8 << 20;

/// The engine has closed its end, the channel failed, or a request broke
/// it: there is nobody to answer, or nothing to answer. What the channel
/// said: the kernel's error where it failed, an unexpected end of file
/// where the engine closed it, invalid data where a request broke it.
#[derive(Debug)]
pub(crate) struct Gone(pub(crate) io::Error);

impl From<Gone> for io::Error {
    fn from(Gone(error): Gone) -> Self {
        error
    }
}

/// The reader's end of its channel.
#[derive(Debug)]
pub(crate) struct Channel<'a> {
    /// The channel the reader was handed.
    socket: &'a dyn channel::Serving,
    /// The archive's bytes read so far, as the archive's [`Counted`]
    /// reader counts them.
    read: Cell<u64>,
    /// The bytes last said.
    said: Cell<u64>,
    /// The bytes decoded since progress was last said.
    decoded: Cell<u64>,
    /// The message being made, [`MAXIMUM_MESSAGE`] bytes, of which the
    /// first `filled` are the answers gathered and not yet written.
    pending: RefCell<Vec<u8>>,
    /// The bytes of `pending` gathered.
    filled: Cell<usize>,
    /// An answer as it is written, before it joins the message.
    answer: RefCell<Vec<u8>>,
    /// Whether a piece of data is being read into the message: an answer
    /// of progress due meanwhile is written alone, the message left as it
    /// is.
    reading: Cell<bool>,
}

/// The room a message has left below which an entry's data is read into
/// the next one: a piece no smaller, so that the messages of a large entry
/// are full ones.
const SMALLEST_PIECE: usize = 4 << 10;

/// The bytes of an [`Answer::Data`] before its data: its tag and its
/// length.
const DATA_HEAD: usize = MAXIMUM_MESSAGE - MAXIMUM_DATA;

impl<'a> Channel<'a> {
    /// The channel of `socket`.
    #[must_use]
    pub(crate) fn new(socket: &'a dyn channel::Serving) -> Self {
        Self {
            socket,
            read: Cell::new(0),
            said: Cell::new(0),
            decoded: Cell::new(0),
            pending: RefCell::new(vec![0; MAXIMUM_MESSAGE]),
            filled: Cell::new(0),
            answer: RefCell::new(Vec::new()),
            reading: Cell::new(false),
        }
    }

    /// The engine's next request, read into `buffer`, which holds a
    /// message, once the answers gathered are written.
    ///
    /// # Errors
    ///
    /// [`Gone`] where the engine closed its end, the channel failed, or the
    /// request broke the channel or does not read.
    pub(crate) fn request(&self, buffer: &mut [u8]) -> Result<Request, Gone> {
        self.flushed()?;
        let frame = match self.socket.request(buffer) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Err(Gone(io::ErrorKind::UnexpectedEof.into())),
            Err(errno) => return Err(Gone(errno.into())),
        };
        frame
            .read::<Requests>(buffer)
            .map(|received| received.message)
            .map_err(|fault| match fault {
                Fault::Channel(errno) => Gone(errno.into()),
                refused => Gone(io::Error::new(io::ErrorKind::InvalidData, refused)),
            })
    }

    /// `answer` gathered into the message being made: that message
    /// written first where `answer` would not fit it, and written with
    /// `answer` where it is one of progress. Every answer fits a message
    /// of its own (the protocol's bounds).
    ///
    /// # Errors
    ///
    /// [`Gone`] where the engine closed its end.
    pub(crate) fn answer(&self, answer: &Answer) -> Result<(), Gone> {
        let mut written = self.answer.borrow_mut();
        written.clear();
        answer.write(&mut written);
        if self.filled.get() + written.len() > MAXIMUM_MESSAGE {
            self.flushed()?;
        }
        let filled = self.filled.get();
        self.pending.borrow_mut()[filled..filled + written.len()].copy_from_slice(&written);
        self.filled.set(filled + written.len());
        if matches!(answer, Answer::Progress { .. }) {
            self.flushed()?;
        }
        Ok(())
    }

    /// The data read from `from` as [`Answer::Data`]s until `from` ends,
    /// each piece read straight into the message being made, after the
    /// answers gathered: that message written first where less than
    /// [`SMALLEST_PIECE`] of it is left. An answer of progress that falls
    /// due as a piece is read -- a decoder may read long for one piece --
    /// is written at once, alone.
    ///
    /// # Errors
    ///
    /// What reading `from` said, and [`Gone`] as an error of the kind
    /// `BrokenPipe`.
    pub(crate) fn data(&self, from: &mut dyn Read) -> Result<(), io::Error> {
        loop {
            if MAXIMUM_MESSAGE - self.filled.get() < DATA_HEAD + SMALLEST_PIECE {
                self.flushed()
                    .map_err(|Gone(error)| io::Error::new(io::ErrorKind::BrokenPipe, error))?;
            }
            let filled = self.filled.get();
            let mut pending = self.pending.borrow_mut();
            let room = &mut pending[filled + DATA_HEAD..];
            let most = room.len();
            self.reading.set(true);
            let read = from.read(room);
            self.reading.set(false);
            let read = match read {
                Ok(0) => return Ok(()),
                Ok(read) => read.min(most),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            let length = u16::try_from(read).unwrap_or(u16::MAX);
            pending[filled] = DATA;
            pending[filled + 1..filled + DATA_HEAD].copy_from_slice(&length.to_le_bytes());
            self.filled.set(filled + DATA_HEAD + read);
        }
    }

    /// The answers gathered written, where there are any.
    fn flushed(&self) -> Result<(), Gone> {
        let filled = self.filled.get();
        if filled == 0 {
            return Ok(());
        }
        self.sent(&self.pending.borrow()[..filled])?;
        self.filled.set(0);
        Ok(())
    }

    /// One message written.
    fn sent(&self, message: &[u8]) -> Result<(), Gone> {
        self.socket
            .answer(message, &[])
            .map_err(|error| Gone(error.into()))
    }

    /// `bytes` more of the archive read: an [`Answer::Progress`] written
    /// once they make [`PROGRESS_EVERY`] since the last.
    fn counted(&self, bytes: u64) -> Result<(), Gone> {
        let read = self.read.get().saturating_add(bytes);
        self.read.set(read);
        if read - self.said.get() >= PROGRESS_EVERY {
            self.progress()?;
        }
        Ok(())
    }

    /// `bytes` more decoded: an [`Answer::Progress`] of the archive's
    /// bytes read written once they make [`DECODED_EVERY`] since the last.
    fn decoded(&self, bytes: u64) -> Result<(), Gone> {
        let decoded = self.decoded.get().saturating_add(bytes);
        self.decoded.set(decoded);
        if decoded >= DECODED_EVERY {
            self.progress()?;
        }
        Ok(())
    }

    /// An [`Answer::Progress`] of the archive's bytes read, written: with
    /// the answers gathered, or alone where a piece of data is being read
    /// into the message. The engine takes progress between any two
    /// answers.
    fn progress(&self) -> Result<(), Gone> {
        let read = self.read.get();
        self.said.set(read);
        self.decoded.set(0);
        let progress = Answer::Progress { bytes: read };
        if self.reading.get() {
            return self.sent(&progress.bytes());
        }
        self.answer(&progress)
    }

    /// The count of the archive's bytes begun again, for a request that
    /// reads it from its start.
    pub(crate) fn recount(&self) {
        self.read.set(0);
        self.said.set(0);
        self.decoded.set(0);
    }
}

/// The archive, read through its channel's count: each read counted, and
/// a read fails as `BrokenPipe` where the engine is gone, so that a reader
/// whose engine left stops at once.
#[derive(Debug)]
pub(crate) struct Counted<'a, R> {
    /// The archive.
    pub(crate) inner: R,
    /// The channel that counts it.
    pub(crate) channel: &'a Channel<'a>,
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.channel
            .counted(u64::try_from(read).unwrap_or(u64::MAX))
            .map_err(|Gone(error)| io::Error::new(io::ErrorKind::BrokenPipe, error))?;
        Ok(read)
    }
}

impl<R: Seek> Seek for Counted<'_, R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

/// A decoder's output, counted on its channel, so that a reader decoding
/// much from little says so at least every [`DECODED_EVERY`] bytes; a
/// read fails as `BrokenPipe` where the engine is gone.
#[derive(Debug)]
pub(crate) struct Decoded<'a, R> {
    /// The decoder.
    pub(crate) inner: R,
    /// The channel that counts it.
    pub(crate) channel: &'a Channel<'a>,
}

impl<R: Read> Read for Decoded<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.channel
            .decoded(u64::try_from(read).unwrap_or(u64::MAX))
            .map_err(|Gone(error)| io::Error::new(io::ErrorKind::BrokenPipe, error))?;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    //! The reader's progress while it decodes. Technique: a boundary case
    //! -- a stream whose decoded bytes are many times its compressed ones
    //! -- served over a channel of the test's, listed and read; oracle: the
    //! rule of [`DECODED_EVERY`], an answer of progress for each of them
    //! decoded, and every byte of the entry's data sent once.

    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;

    use atomos_archive::tar::{Format as TarFormat, Header, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_manager_model::protocol::{Answer, MAXIMUM_MESSAGE, Mode, Request};
    use atomos_archive_methods::Gzip;
    use atomos_syscall::net::{
        AddressFamily, RecvFlags, SendFlags, SocketType, recv, sendmsg, socketpair,
    };

    use super::{DECODED_EVERY, PROGRESS_EVERY};

    #[test]
    fn a_stream_that_decodes_much_from_little_says_its_progress_as_it_decodes() {
        let (file, length, zeros) = zeros();
        let (ours, theirs) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel");
        let serving = std::thread::spawn(move || {
            crate::serve(
                &file,
                length,
                &atomos_confinement::channel::Channel::of(
                    theirs,
                    atomos_confinement::channel::FRAMED,
                )
                .expect("a channel"),
            )
        });
        let list = Request::List {
            entries: 8,
            named: None,
        };
        sendmsg(&ours, &list.bytes(), &[], SendFlags::NOSIGNAL).expect("sent");
        let messages = until(&ours, |answer| matches!(answer, Answer::Listed { .. }));
        drop(ours);
        serving.join().expect("served");
        let progress = answers(&messages)
            .iter()
            .filter(|answer| matches!(answer, Answer::Progress { .. }))
            .count();
        assert!(
            progress >= 4,
            "{progress} answers of progress for {zeros} bytes decoded"
        );
    }

    #[test]
    fn data_that_decodes_much_from_little_says_its_progress_and_every_byte_once() {
        let (file, length, zeros) = zeros();
        let (ours, theirs) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a channel");
        let serving = std::thread::spawn(move || {
            crate::serve(
                &file,
                length,
                &atomos_confinement::channel::Channel::of(
                    theirs,
                    atomos_confinement::channel::FRAMED,
                )
                .expect("a channel"),
            )
        });
        let list = Request::List {
            entries: 8,
            named: None,
        };
        sendmsg(&ours, &list.bytes(), &[], SendFlags::NOSIGNAL).expect("sent");
        let listed = until(&ours, |answer| matches!(answer, Answer::Listed { .. }));
        let format = answers(&listed).iter().find_map(|answer| match answer {
            Answer::Format(format) => Some(*format),
            _ => None,
        });
        let choose = Request::Choose { positions: vec![0] };
        sendmsg(&ours, &choose.bytes(), &[], SendFlags::NOSIGNAL).expect("sent");
        let read = Request::Read {
            mode: Mode::Decoded,
            format: format.expect("its format"),
        };
        sendmsg(&ours, &read.bytes(), &[], SendFlags::NOSIGNAL).expect("sent");
        let messages = until(&ours, |answer| matches!(answer, Answer::Done));
        drop(ours);
        serving.join().expect("served");
        let mut data = 0;
        let mut progress = 0;
        for answer in &answers(&messages) {
            match answer {
                Answer::Data(piece) => {
                    assert!(piece.iter().all(|byte| *byte == 0), "the entry's own bytes");
                    data += piece.len();
                }
                Answer::Progress { .. } => progress += 1,
                _ => {}
            }
        }
        assert_eq!(u64::try_from(data).ok(), Some(zeros), "every byte, once");
        assert!(
            progress >= 4,
            "{progress} answers of progress for {zeros} bytes decoded and sent"
        );
    }

    /// A gzip-compressed tar archive of one file of zeros, many times its
    /// own size, in a file: the file, its length and the zeros.
    fn zeros() -> (std::fs::File, u64, u64) {
        let zeros = 5 * DECODED_EVERY;
        let mut tar = Writer::new(
            Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder"),
            TarFormat::Pax,
        );
        tar.put(
            &Header::file(b"zeros", zeros),
            &mut std::io::repeat(0).take(zeros),
        )
        .expect("written");
        let packed = tar.finish().expect("a tar").finish().expect("a gzip");
        assert!(
            u64::try_from(packed.len()).is_ok_and(|length| length < PROGRESS_EVERY),
            "fewer bytes than one progress of the archive's own"
        );
        let mut file = tempfile::tempfile().expect("a file");
        file.write_all(&packed).expect("written");
        let length = u64::try_from(packed.len()).expect("a length");
        (file, length, zeros)
    }

    /// The messages received on `channel` up to the one that holds the
    /// first answer `last` is true of, that one with them; an answer of
    /// failure fails the test.
    fn until(channel: &OwnedFd, last: impl Fn(&Answer<'_>) -> bool) -> Vec<Vec<u8>> {
        let mut buffer = vec![0; MAXIMUM_MESSAGE];
        let mut messages = Vec::new();
        loop {
            let put = recv(channel, &mut buffer, RecvFlags::empty())
                .expect("an answer")
                .length;
            let message = buffer[..put].to_vec();
            let mut ended = false;
            for answer in Answer::read_message(&message).expect("answers") {
                if let Answer::Failed(failure) = &answer {
                    panic!("{failure}");
                }
                ended |= last(&answer);
            }
            messages.push(message);
            if ended {
                return messages;
            }
        }
    }

    /// The answers `messages` hold, in their order.
    fn answers(messages: &[Vec<u8>]) -> Vec<Answer<'_>> {
        messages
            .iter()
            .flat_map(|message| Answer::read_message(message).expect("answers"))
            .collect()
    }
}
