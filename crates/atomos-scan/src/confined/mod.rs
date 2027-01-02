// SPDX-License-Identifier: Apache-2.0

//! The scan's reader of its feeds: every byte a feed's publisher wrote is
//! read in a confined child of the scan's own, never in the scan
//! ([decision 0139](../../../../docs/decisions/0139-the-desktop-s-helpers-confine-themselves.md)
//! as amended 2027-01-01: a program of atomos's own parses bytes a third
//! party wrote and atomos has not verified as an app does; roadmap
//! M4.341).
//!
//! None of the feeds is signed by its publisher (`crate::feeds`): OSV's
//! archive of an ecosystem, Debian's tracker's export, NVD's feeds and
//! their `.meta`, CISA's catalogue, FIRST's scores and Google's listing of
//! Chromium's releases come over HTTPS from whoever holds the publisher's
//! host, and their digest, taken as they arrive, names what came without
//! vouching for it. So the scan fetches them, keeps them and takes their
//! digest as they came ([`crate::fetch`]) -- and hands each document to
//! the reader to read:
//!
//! - **The reader** ([`child`]) is the program the scan runs in -- the one
//!   binary of atomos's command line, which ships as one binary and runs
//!   where images are built, from no image -- started again at its own
//!   absolute path with [`ENTRY`] as its first argument, never looked for
//!   along a `PATH`; a program of atomos's own calls [`entered`] first
//!   thing in its `main`, so that started so it is the reader and nothing
//!   else. It is started through the one start of a helper
//!   (`atomos_confinement::parent`, decision 0350): the document at 0, a
//!   descriptor of the file it is kept in, open for reading alone, and
//!   never a path; its channel at 1; the scan's standard error at 2; its
//!   request at 3, a sealed memory file ([`request`]). It confines itself
//!   by decision 0139's five layers before it reads a byte of the
//!   document -- its limits, no capabilities, no new privileges and no
//!   dump, Landlock with no path and no port, and the list of system calls
//!   its work was traced to -- and answers a typed value.
//! - **The answer** ([`answer`]) is atomos's own form, CBOR in the
//!   deterministic form, sent in pieces on the channel ([`Piece`]) and read
//!   by a total reader of its own -- never by a feed's reader -- that holds
//!   every item to its shape and its bounds. What breaks it ends the reader
//!   as one that broke its protocol, and the scan takes nothing of it.
//! - **One reader reads one document**, started for it and ended once it
//!   answered ([`Reader::read`]), so that a reader a document took over
//!   reads no other.
//!
//! The scan never calls a feed's reader: each is called by the reader's
//! work ([`child::answered`]) and by the fuzz target of the readers, and a
//! test of the scan's tests holds that a keeper whose reader answers what
//! no document says takes exactly that answer.

pub mod answer;
pub mod child;
pub mod request;

use std::ffi::OsStr;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::time::Duration;

use atomos_confinement::channel::Messages;
use atomos_confinement::parent::{Deadline, Failure, Start, Started};
use atomos_syscall::fs::FileType;

use self::answer::{Answer, Answered};
use self::request::{Request, Work};

/// The first argument that makes a program of atomos's own the scan's
/// reader of its feeds ([`entered`]): a word no command of atomos's is
/// named, beginning with what its hidden entries begin with.
pub const ENTRY: &str = "__feeds";

/// How long a reader is given to answer, and the processor time it may
/// use: the quarter of an hour a feed is given to arrive
/// ([`atomos_http_agent::policy::SCAN`]) -- OSV's archive of Debian, every
/// release's records, and NVD's largest year read in seconds.
pub const WITHIN: Duration = atomos_http_agent::policy::SCAN.deadline();

/// This process, where it was started as the scan's reader of its feeds
/// -- [`ENTRY`] its first argument --, becomes the reader ([`child::main`])
/// and never returns; any other goes on. Called early in a program's
/// `main` -- after nothing but a refusal that reads no word and starts no
/// thread (the command line's under the sandbox's profile, REQ-SEC-11) --,
/// before it starts a thread or reads anything: the reader confines itself
/// while it has one thread.
pub fn entered() {
    if std::env::args_os().nth(1).as_deref() == Some(OsStr::new(ENTRY)) {
        child::main();
    }
}

/// A piece of an answer, as the reader sends it: its next bytes, at most
/// [`Piece::LONGEST_BYTES`] of them, or its end, which says how long the
/// answer was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece<'a> {
    /// The answer's next bytes: `0` and them.
    Bytes(&'a [u8]),
    /// Its end: `1` and its length, eight bytes, little-endian.
    End(u64),
}

impl Piece<'_> {
    /// The longest a piece may be: 64 KiB, within the channel's bound.
    pub const LONGEST: usize = 64 << 10;

    /// The most bytes of an answer one piece carries.
    pub const LONGEST_BYTES: usize = Self::LONGEST - 1;

    /// The piece, as the reader sends it.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        match self {
            Self::Bytes(bytes) => [&[0][..], bytes].concat(),
            Self::End(length) => [&[1][..], &length.to_le_bytes()].concat(),
        }
    }
}

atomos_error::error! {
    /// Why a piece does not read.
    #[error("a piece of an answer that is neither its bytes nor its end")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unpieced;
}

/// The messages the reader sends: pieces of its answer.
#[derive(Debug)]
pub struct Pieces;

impl Messages for Pieces {
    const LONGEST: usize = Piece::LONGEST;
    type Message<'a> = Piece<'a>;
    type Malformed = Unpieced;

    fn read(bytes: &[u8]) -> Result<Piece<'_>, Unpieced> {
        match bytes {
            [0, bytes @ ..] if !bytes.is_empty() => Ok(Piece::Bytes(bytes)),
            [1, length @ ..] => length
                .try_into()
                .map(|length| Piece::End(u64::from_le_bytes(length)))
                .map_err(|_| Unpieced),
            _ => Err(Unpieced),
        }
    }

    fn descriptors(_: &Piece<'_>) -> &'static [FileType] {
        &[]
    }
}

atomos_error::error! {
    /// Why a message came to the reader, which is asked nothing on its
    /// channel: its request is the file it was handed.
    #[error("a message to the reader, which is asked nothing on its channel")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unasked;
}

impl Messages for Unasked {
    const LONGEST: usize = 1;
    type Message<'a> = ();
    type Malformed = Self;

    fn read(_: &[u8]) -> Result<(), Self> {
        Err(Self)
    }

    fn descriptors((): &()) -> &'static [FileType] {
        &[]
    }
}

atomos_error::error! {
    /// How a reader broke its protocol.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Breach {
        /// A message that is no piece of an answer.
        #[error(transparent)]
        Piece(#[from] Unpieced),
        /// More bytes than an answer may be.
        #[error("it answered more than the {} bytes an answer may be", answer::MOST)]
        Long,
        /// An end that says another length than came.
        #[error("it ended its answer of {came} bytes saying {said}")]
        Length {
            /// What the end said.
            said: u64,
            /// What came.
            came: u64,
        },
        /// An answer that does not read.
        #[error(transparent)]
        Answer(#[from] answer::Malformed),
    }
}

/// Why a reader did not answer: the one failure of a helper's, its breach
/// the reader's own.
pub type Unanswered = Failure<Breach>;

atomos_error::error! {
    /// Why the scan did not have a document read: its request could not be
    /// made, or the reader did not answer.
    #[derive(Debug)]
    pub enum NotRead {
        /// The request, or the bytes the scan held in memory, could not be
        /// sealed into the memory file the reader is handed it in: the scan's
        /// own failure, before any reader started.
        #[error(
            "the scan could not seal its request, or what it held, into a memory file for its reader \
         of its feeds"
        )]
        Request(#[source] atomos_confinement::sealed::Error),
        /// The reader did not answer.
        #[error(transparent)]
        Unanswered(#[from] Unanswered),
    }
}

/// A document as the reader is handed it: the file it lies in, open for
/// reading alone, where in it it begins, and how long it is.
#[derive(Debug, Clone, Copy)]
pub struct Document<'a> {
    /// The file.
    pub file: BorrowedFd<'a>,
    /// Where the document begins in it.
    pub at: u64,
    /// How long it is.
    pub length: u64,
}

/// The scan's reader of its feeds, as the scan starts it: its program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader {
    /// The program: the one binary of atomos's command line, or a test's
    /// binary that is the reader where it is started as one.
    program: PathBuf,
}

impl Reader {
    /// The reader `program` is where it is started with [`ENTRY`]: an
    /// absolute path, the launcher's rule.
    #[must_use]
    pub fn at(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// `document` read by a reader started for it, as `work` says -- every
    /// piece of the answer waited for within [`WITHIN`] of the start -- and
    /// the reader ended: its answer, read.
    ///
    /// # Errors
    ///
    /// [`NotRead::Request`], the request could not be sealed; else
    /// [`Unanswered`], the reader ended: it could not be started, or ended,
    /// or was ended at its deadline, before its answer was whole; or its
    /// answer broke its protocol ([`Breach`]).
    pub fn read<T: Answered>(
        &self,
        document: Document<'_>,
        work: Work,
    ) -> Result<Answer<T>, NotRead> {
        self.read_sealing(document, work, atomos_confinement::sealed::sealed)
    }

    /// `bytes` the scan holds in memory -- NVD's `.meta`, as it came --
    /// handed to a reader as a sealed memory file, which nobody can change
    /// once it is sealed, and read as `work` says: [`Reader::read`] of
    /// that file.
    ///
    /// # Errors
    ///
    /// As [`Reader::read`]'s; [`NotRead::Request`] where the bytes, too,
    /// could not be sealed.
    pub fn read_held<T: Answered>(&self, bytes: &[u8], work: Work) -> Result<Answer<T>, NotRead> {
        self.read_held_sealing(bytes, work, atomos_confinement::sealed::sealed)
    }

    /// [`Reader::read_held`], the bytes and the request sealed by `seal`.
    fn read_held_sealing<T: Answered>(
        &self,
        bytes: &[u8],
        work: Work,
        seal: impl Fn(&str, &[u8]) -> Result<OwnedFd, atomos_confinement::sealed::Error>,
    ) -> Result<Answer<T>, NotRead> {
        let sealed = seal("atomos-scan-document", bytes).map_err(NotRead::Request)?;
        let document = Document {
            file: sealed.as_fd(),
            at: 0,
            length: bytes.len() as u64,
        };
        self.read_sealing(document, work, &seal)
    }

    /// [`Reader::read`], its request sealed by `seal`.
    fn read_sealing<T: Answered>(
        &self,
        document: Document<'_>,
        work: Work,
        seal: impl FnOnce(&str, &[u8]) -> Result<OwnedFd, atomos_confinement::sealed::Error>,
    ) -> Result<Answer<T>, NotRead> {
        let request = request::written(&Request {
            at: document.at,
            length: document.length,
            work,
        });
        let request = seal("atomos-scan-request", &request).map_err(NotRead::Request)?;
        let mut reader = Started::start::<Breach>(&Start {
            name: child::NAME,
            program: &self.program,
            arguments: &[OsStr::new(ENTRY)],
            input: Some(document.file),
            further: &[request.as_fd()],
        })?;
        let deadline = Deadline::after(WITHIN);
        let mut buffer = Vec::new();
        let mut answered = Vec::new();
        loop {
            let received = reader.receive::<Pieces, Breach>(&mut buffer, &deadline, None)?;
            match received.message {
                Piece::Bytes(bytes) if answered.len() + bytes.len() > answer::MOST => {
                    return Err(reader.breached(Breach::Long).into());
                }
                Piece::Bytes(bytes) => answered.extend_from_slice(bytes),
                Piece::End(said) if said == answered.len() as u64 => break,
                Piece::End(said) => {
                    let came = answered.len() as u64;
                    return Err(reader.breached(Breach::Length { said, came }).into());
                }
            }
        }
        answer::read(&answered)
            .map_err(|malformed| reader.breached(Breach::Answer(malformed)).into())
    }
}

#[cfg(test)]
mod tests {
    //! The pieces an answer is sent in. Technique: round trip of each kind
    //! of piece, and a partition of what is none. Oracle: the piece written.

    use std::os::fd::AsFd as _;

    use atomos_confinement::channel::Messages as _;

    use super::{Breach, Document, NotRead, Piece, Pieces, Reader, Unasked, Unpieced};
    use crate::confined::request::Work;

    #[test]
    fn a_piece_is_read_back_as_it_was_written_and_nothing_else_is_one() {
        let longest = vec![0; Piece::LONGEST_BYTES];
        for piece in [
            Piece::Bytes(b"a"),
            Piece::Bytes(&longest),
            Piece::End(0),
            Piece::End(u64::MAX),
        ] {
            assert_eq!(Pieces::read(&piece.written()), Ok(piece));
            assert!(piece.written().len() <= Piece::LONGEST);
            assert_eq!(Pieces::descriptors(&piece), &[]);
        }
        for unpieced in [&[][..], &[0][..], &[1, 0][..], &[1; 10][..], &[2, 0][..]] {
            assert_eq!(Pieces::read(unpieced), Err(Unpieced), "{unpieced:?}");
        }
        assert_eq!(Unasked::read(&[0]), Err(Unasked));
        assert_eq!(Unasked::descriptors(&()), &[]);
    }

    #[test]
    fn a_breach_says_how_the_reader_broke_its_protocol() {
        assert_eq!(
            Breach::from(Unpieced).to_string(),
            "a piece of an answer that is neither its bytes nor its end"
        );
        assert_eq!(
            Breach::Long.to_string(),
            "it answered more than the 268435456 bytes an answer may be"
        );
        assert_eq!(
            Breach::Length { said: 2, came: 1 }.to_string(),
            "it ended its answer of 1 bytes saying 2"
        );
        assert_eq!(
            Unasked.to_string(),
            "a message to the reader, which is asked nothing on its channel"
        );
    }

    #[test]
    fn a_request_that_cannot_be_sealed_is_the_scan_s_own_failure_and_starts_no_reader() {
        // A program that is none: a reader started would fail to start.
        let reader = Reader::at("/nonexistent/atomos-scan-reader");
        let file = tempfile::tempfile().expect("a file");
        let document = Document {
            file: file.as_fd(),
            at: 0,
            length: 0,
        };
        let unsealed = reader.read_sealing::<()>(document, Work::Unpacked, |_, _| {
            Err(atomos_confinement::sealed::Error::Unsealed)
        });
        let Err(not_read @ NotRead::Request(_)) = unsealed else {
            panic!("not the request's failure: {unsealed:?}");
        };
        assert_eq!(
            atomos_error::said(&crate::fetch::not_read("cisa-kev", not_read)),
            "cisa-kev's reader could not be asked: the scan could not seal its request, or what \
             it held, into a memory file for its reader of its feeds: a file without every seal"
        );
        // Bytes held in memory that cannot be sealed: the same failure,
        // and no reader started -- nor where the bytes were sealed and the
        // request was not.
        let unsealed = reader.read_held_sealing::<()>(b"a .meta", Work::Meta, |_, _| {
            Err(atomos_confinement::sealed::Error::Unsealed)
        });
        assert!(matches!(unsealed, Err(NotRead::Request(_))), "{unsealed:?}");
        let sealed_once = std::cell::Cell::new(false);
        let unsealed = reader.read_held_sealing::<()>(b"a .meta", Work::Meta, |name, bytes| {
            if sealed_once.replace(true) {
                Err(atomos_confinement::sealed::Error::Unsealed)
            } else {
                atomos_confinement::sealed::sealed(name, bytes)
            }
        });
        assert!(matches!(unsealed, Err(NotRead::Request(_))), "{unsealed:?}");
        // Sealed, the same request starts the reader, which fails to start.
        let started = reader.read::<()>(document, Work::Unpacked);
        assert!(
            matches!(started, Err(NotRead::Unanswered(_))),
            "{started:?}"
        );
    }
}
