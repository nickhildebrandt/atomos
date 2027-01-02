// SPDX-License-Identifier: Apache-2.0

//! A connection's bytes: what it read and its handler has not used yet,
//! held in one block of the thread's pool, and what its handler queued to
//! send and the kernel has not taken yet, in blocks or in bodies shared
//! with other connections -- both given back to the pool as soon as they
//! are empty, and both bounded.

use std::collections::VecDeque;
use std::io::{self, IoSlice, Read, Write};
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::Arc;

use atomos_cryptography::tls::nonblocking::{Session, Step, Want};
use atomos_event_loop::Watching;
use atomos_syscall::net;
use atomos_syscall_process::Errno;

use crate::buffers::{Block, Pool};
use crate::{Bounds, Peer, Phase};

/// A connection's socket as its thread holds it: the holder's end of its
/// source in the thread's loop, which reads and writes it and says what
/// the loop watches it for.
pub(crate) type Held = Watching<Rc<OwnedFd>>;

/// The most parts one vectored send hands the kernel.
const PARTS_A_SEND: usize = 64;

/// The most bytes of a TLS record (RFC 9846 section 5.1): what one write
/// over TLS gathers.
pub(crate) const RECORD: usize = 16 << 10;

/// What a connection read and its handler has not used yet.
#[derive(Debug, Default)]
pub(crate) struct Input {
    /// The block, while it holds something or is being read into.
    block: Option<Block>,
    /// Where what is not used yet starts in the block.
    start: usize,
    /// Where it ends.
    end: usize,
}

/// What a read into a connection's input came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Came {
    /// So many bytes more, and whether more may be read at once: the read
    /// filled the room it was given, so that more may wait in the socket
    /// or -- over TLS -- decrypted in the session, of which the socket
    /// says nothing; or, over TLS, the session holds more of what it read
    /// ahead. Where not, all there was is read, and the socket says when
    /// it has more. A TLS session reads all the socket has at once and
    /// hands over a record's bytes alone, never the next record's: one it
    /// holds whole is handed over at the next read without the socket, and
    /// one it holds a part of answers that read nothing, waiting for the
    /// rest from the socket.
    Bytes {
        /// How many.
        count: usize,
        /// Whether the read filled its room.
        more: bool,
    },
    /// The peer sends no more.
    Ended,
    /// Nothing yet: the socket has nothing, or -- a TLS session's read
    /// that answers the peer's key update, or flushes what it owes -- no
    /// room to write; or the TLS session is not begun, the peer having
    /// said nothing.
    Waits(Want),
    /// The pool had no block to read into.
    NoBlock,
    /// The block is full of what the handler did not use.
    Full,
}

impl Input {
    /// What is read and not used yet.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.block
            .as_ref()
            .and_then(|block| block.bytes().get(self.start..self.end))
            .unwrap_or_default()
    }

    /// Whether nothing is read and not used.
    pub(crate) const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// The first `count` bytes used: at most what there is.
    pub(crate) fn consume(&mut self, count: usize) {
        self.start = self.start.saturating_add(count).min(self.end);
    }

    /// The block given back where it holds nothing.
    pub(crate) fn release(&mut self, pool: &mut Pool) {
        if self.is_empty()
            && let Some(block) = self.block.take()
        {
            pool.give(block);
            self.start = 0;
            self.end = 0;
        }
    }

    /// At most `most` bytes read from `transport` into the block, which is
    /// taken from `pool` where the input has none.
    pub(crate) fn read(
        &mut self,
        transport: &mut Transport,
        pool: &mut Pool,
        most: usize,
    ) -> Result<Came, io::Error> {
        if self.block.is_none() {
            self.block = pool.take();
            self.start = 0;
            self.end = 0;
        }
        let Some(block) = self.block.as_mut() else {
            return Ok(Came::NoBlock);
        };
        if self.end == block.len() {
            if self.start == 0 {
                return Ok(Came::Full);
            }
            // What is not used moved to the block's start.
            block.bytes_mut().copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let room = block.len() - self.end;
        let into = &mut block.bytes_mut()[self.end..self.end + room.min(most.max(1))];
        let read = transport.read(into)?;
        if let Came::Bytes { count, .. } = read {
            self.end += count;
        }
        Ok(read)
    }
}

/// A part of what is queued to send.
#[derive(Debug)]
enum Segment {
    /// Bytes copied into a block of the pool, from `start` to `end`.
    Block {
        block: Block,
        start: usize,
        end: usize,
    },
    /// A body shared with other connections, from `start` on.
    Shared { bytes: Arc<[u8]>, start: usize },
}

impl Segment {
    /// The bytes not sent yet.
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Block { block, start, end } => {
                block.bytes().get(*start..*end).unwrap_or_default()
            }
            Self::Shared { bytes, start } => bytes.get(*start..).unwrap_or_default(),
        }
    }

    /// `count` more of its bytes sent.
    fn advance(&mut self, count: usize) {
        match self {
            Self::Block { start, .. } | Self::Shared { start, .. } => *start += count,
        }
    }

    /// Its block and where its bytes end there, where it is a block's.
    fn room(&mut self) -> Option<(&mut Block, &mut usize)> {
        match self {
            Self::Block { block, end, .. } => Some((block, end)),
            Self::Shared { .. } => None,
        }
    }

    /// Its block, where it has one, given back to `pool`.
    fn give_back(self, pool: &mut Pool) {
        match self {
            Self::Block { block, .. } => pool.give(block),
            Self::Shared { .. } => {}
        }
    }
}

/// What a connection's handler queued to send.
#[derive(Debug, Default)]
pub(crate) struct Output {
    segments: VecDeque<Segment>,
    /// The bytes queued and not sent.
    queued: usize,
    /// The bytes the kernel took of it, all told: what its send progress
    /// is reckoned by.
    taken: u64,
}

atomos_error::error! {
    /// A send refused: the connection's bound on what it queues, or the
    /// thread's on its blocks, reached. Nothing of it was queued.
    #[error("the connection's output is full")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Full;
}

impl Output {
    /// The bytes queued and not sent.
    pub(crate) const fn queued(&self) -> usize {
        self.queued
    }

    /// Whether nothing is queued.
    pub(crate) const fn is_empty(&self) -> bool {
        self.queued == 0
    }

    /// The bytes the kernel took of what was queued, all told.
    pub(crate) const fn taken(&self) -> u64 {
        self.taken
    }

    /// The room left in the last block queued, which a send fills before
    /// it takes another.
    fn tail_room(&self) -> usize {
        match self.segments.back() {
            Some(Segment::Block { block, end, .. }) => block.len() - end,
            Some(Segment::Shared { .. }) | None => 0,
        }
    }

    /// `bytes` copied into blocks of `pool`, after what is queued.
    pub(crate) fn send(&mut self, bytes: &[u8], pool: &mut Pool, most: usize) -> Result<(), Full> {
        if self.queued.saturating_add(bytes.len()) > most {
            return Err(Full);
        }
        let more = bytes.len().saturating_sub(self.tail_room());
        if more.div_ceil(pool.size()) > pool.available() {
            return Err(Full);
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            let copied = match self.segments.back_mut() {
                Some(Segment::Block { block, end, .. }) if *end < block.len() => {
                    fill(block, end, rest)
                }
                Some(Segment::Block { .. } | Segment::Shared { .. }) | None => {
                    // There is a block for it: the pool's were counted.
                    let mut block = pool.take().ok_or(Full)?;
                    let mut end = 0;
                    let copied = fill(&mut block, &mut end, rest);
                    self.segments.push_back(Segment::Block {
                        block,
                        start: 0,
                        end,
                    });
                    copied
                }
            };
            self.queued += copied;
            rest = &rest[copied..];
        }
        Ok(())
    }

    /// `bytes` queued as they are, shared rather than copied -- but where
    /// `copied` and the last block queued has room for them, copied there:
    /// over TLS every byte is copied into a record all the same, and a
    /// copy made now leaves the body's count, which every thread that
    /// sends it writes, alone, and the answer in one segment, written
    /// from where it lies (measurement 0568).
    pub(crate) fn send_shared(
        &mut self,
        bytes: &Arc<[u8]>,
        most: usize,
        copied: bool,
    ) -> Result<(), Full> {
        if self.queued.saturating_add(bytes.len()) > most {
            return Err(Full);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        self.queued += bytes.len();
        let tail = self
            .segments
            .back_mut()
            .filter(|_| copied)
            .and_then(Segment::room);
        if let Some((block, end)) = tail.filter(|(block, end)| block.len() - **end >= bytes.len()) {
            fill(block, end, bytes);
        } else {
            self.segments.push_back(Segment::Shared {
                bytes: Arc::clone(bytes),
                start: 0,
            });
        }
        Ok(())
    }

    /// What is queued handed to `transport` until it is all sent or the
    /// kernel takes no more: `None` where it was all sent, else what the
    /// transport waits for -- room in the socket, or, over TLS, something
    /// to read first. The blocks sent are given back to `pool`. Over TLS,
    /// segments are gathered into `record` -- the thread's, a record's
    /// room -- so that a head and its body go in one record and one send,
    /// not one each; one segment that is all or fills a record is written
    /// from where it lies.
    pub(crate) fn flush(
        &mut self,
        transport: &mut Transport,
        pool: &mut Pool,
        record: &mut Vec<u8>,
    ) -> Result<Option<Want>, io::Error> {
        while !self.is_empty() {
            let sent = match transport {
                Transport::Plain(socket) => {
                    let mut parts = [IoSlice::new(&[]); PARTS_A_SEND];
                    let mut count = 0;
                    for (part, segment) in parts.iter_mut().zip(&self.segments) {
                        *part = IoSlice::new(segment.bytes());
                        count += 1;
                    }
                    match net::send_vectored(socket, parts.get(..count).unwrap_or_default()) {
                        Ok(sent) => sent,
                        Err(errno) if errno == Errno::AGAIN => return Ok(Some(Want::Write)),
                        Err(errno) => return Err(errno.into()),
                    }
                }
                // Nothing is answered before the session is begun, at the
                // peer's first bytes.
                Transport::Silent(_) => return Ok(Some(Want::Read)),
                Transport::Tls(session) => {
                    // The first segment is written from where it lies where
                    // it is all that is queued or fills a record alone; else
                    // the segments are gathered into a record's room.
                    let first = self.segments.front().map_or_default(Segment::bytes);
                    let bytes = if first.len() == self.queued || first.len() >= RECORD {
                        first.get(..RECORD).unwrap_or(first)
                    } else {
                        gathered(&self.segments, record)
                    };
                    // A write the socket had no room for is made again with
                    // the same bytes first, as OpenSSL asks: the segments
                    // only grow at their end until bytes are sent.
                    match session.write(bytes).map_err(io::Error::other)? {
                        Step::Done(sent) => sent,
                        Step::Wants(want) => return Ok(Some(want)),
                    }
                }
            };
            self.advance(sent, pool);
        }
        Ok(None)
    }

    /// `count` bytes sent: the segments sent whole -- and those left
    /// empty at its end -- taken off, their blocks given back.
    fn advance(&mut self, mut count: usize, pool: &mut Pool) {
        self.queued = self.queued.saturating_sub(count);
        self.taken = self
            .taken
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        let mut whole = 0;
        for segment in &mut self.segments {
            let left = segment.bytes().len();
            if count < left {
                segment.advance(count);
                break;
            }
            count -= left;
            whole += 1;
        }
        for segment in self.segments.drain(..whole) {
            segment.give_back(pool);
        }
    }

    /// Every block given back: the connection is gone.
    pub(crate) fn release(&mut self, pool: &mut Pool) {
        for segment in self.segments.drain(..) {
            segment.give_back(pool);
        }
        self.queued = 0;
    }
}

/// The first record's worth of `segments` gathered into `record`, emptied
/// first: so that a head and its body go in one record and one send.
fn gathered<'a>(segments: &VecDeque<Segment>, record: &'a mut Vec<u8>) -> &'a [u8] {
    record.clear();
    for segment in segments {
        let room = RECORD - record.len();
        if room == 0 {
            break;
        }
        let bytes = segment.bytes();
        record.extend_from_slice(bytes.get(..room.min(bytes.len())).unwrap_or_default());
    }
    record
}

/// As many of `bytes` as `block` has room for after `end` copied there,
/// `end` moved past them; how many.
fn fill(block: &mut Block, end: &mut usize, bytes: &[u8]) -> usize {
    let count = (block.len() - *end).min(bytes.len());
    block.bytes_mut()[*end..*end + count].copy_from_slice(&bytes[..count]);
    *end += count;
    count
}

/// A connection's socket as TLS reads and writes it: what the kernel
/// answers, `EAGAIN` as [`io::ErrorKind::WouldBlock`].
#[derive(Debug)]
pub(crate) struct Socket(pub(crate) Held);

impl Read for Socket {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, io::Error> {
        atomos_syscall::io::read(&self.0, buffer).map_err(io::Error::from)
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, io::Error> {
        net::send(&self.0, bytes).map_err(io::Error::from)
    }

    fn flush(&mut self) -> Result<(), io::Error> {
        Ok(())
    }
}

/// How a connection's bytes are carried.
#[derive(Debug)]
pub(crate) enum Transport {
    /// As they are, on the socket.
    Plain(Held),
    /// In TLS records, the peer having said nothing yet: its session is
    /// begun at its first bytes, so that a connection that says nothing
    /// holds no session -- OpenSSL's object and the buffers its first
    /// step takes, 47 KB against the reactor's own 750 B (finding
    /// speed-r18-8).
    Silent(Held),
    /// In TLS records.
    Tls(Box<Session<Socket>>),
}

impl Transport {
    /// The socket's holder's end.
    pub(crate) fn held(&self) -> &Held {
        match self {
            Self::Plain(held) | Self::Silent(held) => held,
            Self::Tls(session) => &session.get_ref().0,
        }
    }

    /// Whether its bytes go in TLS records.
    const fn is_tls(&self) -> bool {
        matches!(self, Self::Silent(_) | Self::Tls(_))
    }

    /// Bytes read into `into`.
    fn read(&mut self, into: &mut [u8]) -> Result<Came, io::Error> {
        let room = into.len();
        match self {
            Self::Plain(socket) => match atomos_syscall::io::read(&*socket, into) {
                Ok(count) => Ok(came(count, count == room)),
                Err(errno) if errno == Errno::AGAIN => Ok(Came::Waits(Want::Read)),
                Err(errno) => Err(errno.into()),
            },
            Self::Silent(_) => Ok(Came::Waits(Want::Read)),
            Self::Tls(session) => match session.read(into).map_err(io::Error::other)? {
                // What the session read ahead past this record is read at
                // once: a whole record without the socket, a part of one
                // answering nothing until the rest comes -- so that a read
                // made again for it costs a `read(2)` where a record
                // straddles two reads alone, and the connection waits for
                // the socket, never spins.
                Step::Done(count) => Ok(came(count, count == room || session.holds_unread())),
                Step::Wants(want) => Ok(Came::Waits(want)),
            },
        }
    }
}

/// What a read of `count` bytes came to, `more` to be read at once or
/// not: nought is the peer's end.
const fn came(count: usize, more: bool) -> Came {
    if count == 0 {
        Came::Ended
    } else {
        Came::Bytes { count, more }
    }
}

/// A connection as its handler sees it while it serves: what came, and
/// where what it answers goes.
#[derive(Debug)]
pub struct Io<'a> {
    pub(crate) input: &'a mut Input,
    pub(crate) output: &'a mut Output,
    pub(crate) pool: &'a mut Pool,
    pub(crate) bounds: &'a Bounds,
    pub(crate) phase: Option<Phase>,
    pub(crate) served: u64,
    pub(crate) ended: bool,
    pub(crate) transport: &'a Transport,
    pub(crate) peer: &'a Peer,
    pub(crate) thread: usize,
}

impl Io<'_> {
    /// What came and was not used yet, in order.
    #[must_use]
    pub fn input(&self) -> &[u8] {
        self.input.bytes()
    }

    /// The first `count` bytes of the input used: they are gone from it.
    pub fn consume(&mut self, count: usize) {
        self.input.consume(count);
    }

    /// Whether the peer sends no more: what is in the input is all.
    #[must_use]
    pub const fn ended(&self) -> bool {
        self.ended
    }

    /// `bytes` queued to send, copied, after what is queued.
    ///
    /// # Errors
    ///
    /// [`Full`] where the connection queued its bound already, or the
    /// thread lent all its blocks; nothing of `bytes` is queued.
    pub fn send(&mut self, bytes: &[u8]) -> Result<(), Full> {
        self.output.send(bytes, self.pool, self.bounds.output)
    }

    /// `bytes` queued to send as they are -- a body many connections
    /// send, held once, its count written only where it is held. Over TLS
    /// one the last block queued has room for is copied there instead,
    /// as every byte is copied into a record all the same.
    ///
    /// # Errors
    ///
    /// [`Full`] where the connection would queue more than its bound.
    pub fn send_shared(&mut self, bytes: &Arc<[u8]>) -> Result<(), Full> {
        let copied = self.transport.is_tls();
        self.output.send_shared(bytes, self.bounds.output, copied)
    }

    /// How many bytes more may be queued: what the connection's bound
    /// leaves, and the thread's pool -- a handler that has no room leaves
    /// its request in the input, and is served it again once its answer
    /// is sent, or a block is given back.
    #[must_use]
    pub fn room(&self) -> usize {
        let lendable = self
            .pool
            .available()
            .saturating_mul(self.pool.size())
            .saturating_add(self.output.tail_room());
        self.bounds
            .output
            .saturating_sub(self.output.queued())
            .min(lendable)
    }

    /// The connection in `phase` from now: its deadline that phase's,
    /// counted from now -- or, while an answer is queued, from the moment
    /// it is all handed to the kernel, the send progress deadline holding
    /// the connection until then.
    pub const fn phase(&mut self, phase: Phase) {
        self.phase = Some(phase);
    }

    /// One request served, counted.
    pub const fn served(&mut self) {
        self.served += 1;
    }

    /// The protocol the TLS handshake agreed (ALPN), where it agreed one:
    /// asked of the session as the handler asks, not at each request.
    #[must_use]
    pub fn protocol(&self) -> Option<&[u8]> {
        match self.transport {
            Transport::Tls(session) => session.protocol(),
            Transport::Plain(_) | Transport::Silent(_) => None,
        }
    }

    /// Who is at the other end: a TCP peer's address, or the user the
    /// kernel named at a Unix socket's `connect`.
    #[must_use]
    pub const fn peer(&self) -> &Peer {
        self.peer
    }

    /// The index of the thread that holds the connection.
    #[must_use]
    pub const fn thread(&self) -> usize {
        self.thread
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::sync::Arc;

    use atomos_cryptography::tls::Client;
    use atomos_cryptography::tls::nonblocking::{Acceptor, Session, Step, Want};
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_event_loop::Generic;

    use super::{Came, Full, Held, Input, Output, RECORD, Segment, Socket, Transport, gathered};
    use crate::buffers::Pool;

    /// The holder's end of `socket` as a source, in no loop.
    fn held(socket: UnixStream) -> Held {
        Generic::<_, Infallible>::new(Rc::new(OwnedFd::from(socket))).watching()
    }

    /// A plain transport over one end of a socket pair, and the other end.
    fn pair() -> (Transport, UnixStream) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        (Transport::Plain(held(ours)), theirs)
    }

    /// A TLS transport over one end of a socket pair, its handshake made,
    /// and the client's session over the other end.
    fn tls_pair() -> (Transport, Session<UnixStream>) {
        let acceptor = Acceptor::self_certified("pair.test", &[]).expect("an acceptor");
        let client = Client::trusting_only(
            acceptor.certificate().as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        theirs.set_nonblocking(true).expect("not waiting");
        let mut server = acceptor.session(Socket(held(ours))).expect("a session");
        let mut client = client.session("pair.test", theirs, &[]).expect("a session");
        for _ in 0..100 {
            let both = (
                server.handshake().expect("the server's step"),
                client.handshake().expect("the client's step"),
            );
            if both == (Step::Done(()), Step::Done(())) {
                return (Transport::Tls(Box::new(server)), client);
            }
        }
        panic!("the handshake did not end in a hundred steps");
    }

    #[test]
    fn input_is_read_into_one_block_used_in_order_and_given_back_once_empty() {
        let (mut transport, mut theirs) = pair();
        let mut pool = Pool::new(8, 1, 1);
        let mut input = Input::default();
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Waits(Want::Read)
        );
        theirs.write_all(b"abcdefghij").expect("written");
        // Each read filled its room: more may be there.
        assert_eq!(
            input.read(&mut transport, &mut pool, 3).expect("read"),
            Came::Bytes {
                count: 3,
                more: true
            }
        );
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Bytes {
                count: 5,
                more: true
            }
        );
        assert_eq!(input.bytes(), b"abcdefgh");
        // Full of what is not used.
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Full
        );
        input.consume(6);
        // Moved to the block's start, and read on: what the socket had,
        // short of the room, and no more at once.
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Bytes {
                count: 2,
                more: false
            }
        );
        assert_eq!(input.bytes(), b"ghij");
        input.release(&mut pool);
        assert_eq!(pool.available(), 0);
        input.consume(usize::MAX);
        input.release(&mut pool);
        assert_eq!(pool.available(), 1);
        // Its end: of the socket, whoever else holds a descriptor of it.
        theirs
            .shutdown(std::net::Shutdown::Write)
            .expect("its sending ended");
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Ended
        );
        // A pool lent out: no block.
        let mut empty = Pool::new(8, 0, 0);
        assert_eq!(
            Input::default()
                .read(&mut transport, &mut empty, 64)
                .expect("read"),
            Came::NoBlock
        );
    }

    #[test]
    fn output_is_bounded_sent_in_order_and_its_blocks_given_back() {
        let (mut transport, mut theirs) = pair();
        let mut pool = Pool::new(4, 3, 3);
        let mut output = Output::default();
        output.send(b"head", &mut pool, 16).expect("queued");
        output
            .send_shared(&Arc::from(&b"-body-"[..]), 16, false)
            .expect("queued");
        output.send(b"tail!", &mut pool, 16).expect("queued");
        assert_eq!(output.queued(), 15);
        // Past the connection's bound, and past the pool's.
        assert_eq!(output.send(b"xx", &mut pool, 16), Err(Full));
        assert_eq!(output.send(b"x", &mut pool, 64), Ok(()));
        assert_eq!(output.send(b"12345678", &mut pool, 64), Err(Full));
        assert_eq!(pool.available(), 0);
        assert_eq!(
            output
                .flush(&mut transport, &mut pool, &mut Vec::new())
                .expect("flushed"),
            None
        );
        assert!(output.is_empty());
        assert_eq!((pool.available(), output.taken()), (3, 16));
        let mut received = [0; 16];
        theirs.read_exact(&mut received).expect("read");
        assert_eq!(&received, b"head-body-tail!x");
        // A queue the kernel has no room for is left, and sent as it has.
        let big: Arc<[u8]> = vec![7; 4 << 20].into();
        output.send_shared(&big, usize::MAX, false).expect("queued");
        assert_eq!(
            output
                .flush(&mut transport, &mut pool, &mut Vec::new())
                .expect("flushed"),
            Some(Want::Write)
        );
        assert!(output.queued() > 0);
        output.release(&mut pool);
        assert!(output.is_empty());
    }

    /// Verifies: REQ-SERVING-16 (a TLS session begun at the peer's first
    /// bytes). Technique: state-transition. Oracle: specification.
    ///
    /// A TLS connection whose peer said nothing has no session yet: a read
    /// waits for the socket, and what is queued waits with it, its bytes
    /// counted for records.
    #[test]
    fn a_silent_tls_connection_reads_and_sends_nothing_until_its_session_is_begun() {
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let mut transport = Transport::Silent(held(ours));
        assert!(transport.is_tls());
        let mut pool = Pool::new(8, 2, 2);
        assert_eq!(
            Input::default()
                .read(&mut transport, &mut pool, 8)
                .expect("read"),
            Came::Waits(Want::Read)
        );
        let mut output = Output::default();
        output.send(b"early", &mut pool, 8).expect("queued");
        assert_eq!(
            output
                .flush(&mut transport, &mut pool, &mut Vec::new())
                .expect("flushed"),
            Some(Want::Read)
        );
        assert_eq!((output.queued(), output.taken()), (5, 0));
        output.release(&mut pool);
        assert!(!pair().0.is_tls());
    }

    #[test]
    fn a_shared_body_is_bounded_an_empty_one_queues_nothing_and_a_gone_connection_gives_all_back() {
        let mut pool = Pool::new(4, 2, 2);
        let mut output = Output::default();
        output.send(b"abcdef", &mut pool, 64).expect("queued");
        assert_eq!(
            output.send_shared(&Arc::from(&b"body"[..]), 8, false),
            Err(Full)
        );
        assert_eq!(output.send_shared(&Arc::from(&b""[..]), 8, true), Ok(()));
        output
            .send_shared(&Arc::from(&b"body"[..]), 64, false)
            .expect("queued");
        assert_eq!((output.queued(), pool.available()), (10, 0));
        // Sent to the end of a block: the block, and nothing more, given
        // back.
        output.advance(4, &mut pool);
        assert_eq!((output.queued(), pool.available()), (6, 1));
        output.release(&mut pool);
        assert_eq!((output.queued(), pool.available()), (0, 2));
    }

    #[test]
    fn a_peer_that_reads_no_more_fails_the_send_and_one_gone_with_bytes_unread_fails_the_read() {
        let (mut transport, theirs) = pair();
        let mut pool = Pool::new(8, 2, 2);
        let mut output = Output::default();
        output.send(b"answer", &mut pool, 64).expect("queued");
        theirs
            .shutdown(std::net::Shutdown::Read)
            .expect("its reading ended");
        assert!(
            output
                .flush(&mut transport, &mut pool, &mut Vec::new())
                .is_err()
        );
        output.release(&mut pool);
        let (mut transport, mut theirs) = pair();
        let mut input = Input::default();
        theirs.write_all(b"x").expect("written");
        assert_eq!(
            input.read(&mut transport, &mut pool, 1).expect("read"),
            Came::Bytes {
                count: 1,
                more: true
            }
        );
        output.send(b"unread", &mut pool, 64).expect("queued");
        assert_eq!(
            output
                .flush(&mut transport, &mut pool, &mut Vec::new())
                .expect("sent"),
            None
        );
        drop(theirs);
        assert!(input.read(&mut transport, &mut pool, 64).is_err());
    }

    #[test]
    fn an_answer_over_tls_goes_in_records_until_the_socket_has_no_room() {
        let (mut transport, mut client) = tls_pair();
        let mut pool = Pool::new(8, 1, 1);
        let mut output = Output::default();
        let mut input = Input::default();
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Waits(Want::Read)
        );
        assert_eq!(client.write(b"hi").expect("written"), Step::Done(2));
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Bytes {
                count: 2,
                more: false
            }
        );
        // A record past a read's room: its rest stays in the session, where
        // the socket says nothing of it.
        assert_eq!(client.write(b"record").expect("written"), Step::Done(6));
        assert_eq!(
            input.read(&mut transport, &mut pool, 4).expect("read"),
            Came::Bytes {
                count: 4,
                more: true
            }
        );
        // The rest fills what is left of the block: more may be there, and
        // a read made again says what -- the socket's nothing, not a spin.
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Bytes {
                count: 2,
                more: true
            }
        );
        input.consume(8);
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Waits(Want::Read)
        );
        // More than a record, more than the socket holds: sent a record at
        // a time until it is full.
        let head: Arc<[u8]> = vec![7; 3 << 20].into();
        let body: Arc<[u8]> = vec![8; 1 << 20].into();
        output.send_shared(&head, usize::MAX, true).expect("queued");
        output.send_shared(&body, usize::MAX, true).expect("queued");
        let mut record = Vec::new();
        assert_eq!(
            output
                .flush(&mut transport, &mut pool, &mut record)
                .expect("flushed"),
            Some(Want::Write)
        );
        assert!(output.queued() < 4 << 20);
        // The peer's close is the end.
        assert_eq!(client.close().expect("closed"), Step::Done(()));
        assert_eq!(
            input.read(&mut transport, &mut pool, 64).expect("read"),
            Came::Ended
        );
    }

    /// Verifies: decision 0381 §5 (a head and its body in one record and
    /// one send), measurement 0568. Technique: scenario, a body copied,
    /// one too long for the block's room, and one shared. Oracle:
    /// specification, what the client reads and the body's count.
    ///
    /// Over TLS a shared body the last block has room for is copied there,
    /// its count left alone, and the answer written from where it lies;
    /// one too long for the room, or one not copied, is held as it is and
    /// gathered with its head into one record. Each answer comes whole.
    #[test]
    fn over_tls_a_body_is_copied_where_it_fits_or_gathered_and_each_answer_comes_whole() {
        let (mut transport, mut client) = tls_pair();
        let mut pool = Pool::new(16, 4, 4);
        let mut output = Output::default();
        let mut record = Vec::new();
        let body: Arc<[u8]> = Arc::from(&b"body"[..]);
        // What the client reads is the answer, whole, in one read.
        let mut answered =
            |output: &mut Output, pool: &mut Pool, record: &mut Vec<u8>, answer: &[u8]| {
                assert_eq!(
                    output.flush(&mut transport, pool, record).expect("flushed"),
                    None
                );
                let mut received = [0; 64];
                let step = client.read(&mut received).expect("read");
                assert_eq!(
                    (step, received.get(..answer.len())),
                    (Step::Done(answer.len()), Some(answer))
                );
            };
        // Copied into the head's block: one segment, the count untouched.
        output.send(b"head:", &mut pool, 64).expect("queued");
        output.send_shared(&body, 64, true).expect("queued");
        assert_eq!((output.segments.len(), Arc::strong_count(&body)), (1, 1));
        answered(&mut output, &mut pool, &mut record, b"head:body");
        assert_eq!(record, b"");
        // Too long for the room the head's block has left: held, gathered.
        output
            .send(b"a longer head:", &mut pool, 64)
            .expect("queued");
        output.send_shared(&body, 64, true).expect("queued");
        assert_eq!((output.segments.len(), Arc::strong_count(&body)), (2, 2));
        answered(&mut output, &mut pool, &mut record, b"a longer head:body");
        assert_eq!(record, b"a longer head:body");
        // Not copied: held, gathered; given back once sent.
        output.send(b"head:", &mut pool, 64).expect("queued");
        output.send_shared(&body, 64, false).expect("queued");
        assert_eq!((output.segments.len(), Arc::strong_count(&body)), (2, 2));
        answered(&mut output, &mut pool, &mut record, b"head:body");
        assert_eq!((output.segments.len(), Arc::strong_count(&body)), (0, 1));
        assert_eq!(pool.available(), 4);
    }

    /// Verifies: decision 0381 §5 (a head and its body in one record).
    /// Technique: boundary, segments longer than a record together.
    /// Oracle: specification.
    ///
    /// Segments are gathered up to a record's length and no further: the
    /// record ends within the second, and the third waits for the next.
    #[test]
    fn segments_past_a_record_are_gathered_to_its_length_alone() {
        let shared = |byte: u8, count: usize| Segment::Shared {
            bytes: Arc::from(vec![byte; count]),
            start: 0,
        };
        let segments = VecDeque::from([shared(1, 5), shared(2, RECORD), shared(3, 3)]);
        let mut record = Vec::new();
        let expected = [vec![1; 5], vec![2; RECORD - 5]].concat();
        assert_eq!(gathered(&segments, &mut record), expected.as_slice());
    }
}
