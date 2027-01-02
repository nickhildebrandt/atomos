// SPDX-License-Identifier: Apache-2.0

//! The feeds' reader: the one process that reads a byte of what a feed's
//! publisher wrote (decision 0139 as amended 2027-01-01).
//!
//! It takes what the scan handed it (`atomos_confinement::helper`,
//! decision 0350): the document at 0 -- the file a feed is kept in, or a
//! sealed memory file of NVD's `.meta` --, its channel at 1, and its
//! request at 3, a sealed memory file whose bytes it takes before anything
//! else ([`taken`]). Then it confines itself ([`confine`]) by its
//! [`LIMITS`] and its list of system calls, `data/system-calls`, the
//! trace of its reference work: it opens no path, reaches no port, starts
//! no program and writes no file. Confined, it reads its request, reads
//! the document as the request says by the feed's one reader -- the
//! document's bytes read where they lie in the file, by `pread(2)`, never
//! past the document's end -- and answers in pieces on its channel
//! ([`super::Piece`]); then it waits until the scan ends it. One reader
//! reads one document.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt as _;

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::Gzip;
use atomos_confinement::channel::Serving;
use atomos_confinement::helper::{self, Ended, Given};
use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::AllowList;
use atomos_intake::chromiumdash;
use atomos_syscall::io::{Access, Kind};
use atomos_syscall_process::bounded;

use super::answer::{self, Answer, Answered, Held};
use super::request::{self, Request, Work};
use super::{Piece, Unasked};
use crate::digesting::Hashing;
use crate::feeds::{ARRIVING, UNPACKED, epss, kev, nvd, osv, tracker};

/// The reader, as what it says of its work names it.
pub const NAME: &str = "the scan's reader of its feeds";

/// The reader's limits, sized by what it holds at most. Its address
/// space, two gibibytes: the program mapped whole -- the one binary of
/// atomos's command line, or a test's, larger by its debug information --;
/// OSV's archive's central directory as large as it is read
/// ([`osv::DIRECTORY`], 256 MiB) and one record inflated as large as a
/// record is read ([`osv::LARGEST`], 64 MiB); an answer held as its values
/// and as its bytes, each within [`answer::MOST`] (256 MiB); and gzip's
/// window, within [`PRESET_MEMORY`] -- under a gibibyte together, and as
/// much again for what the allocator holds beside. No file grown: it
/// writes into no file. Eight descriptors, of which it holds four. And the
/// time it is given to answer ([`super::WITHIN`], a quarter of an hour) of
/// processor time, at which the kernel ends a reader a hostile document
/// keeps busy, whether or not the scan is still there to end it.
pub const LIMITS: Limits = Limits {
    address_space: 2 << 30,
    file_size: 0,
    descriptors: 8,
    processor_seconds: super::WITHIN.as_secs(),
};

/// Why the reader refuses NVD's `.meta` that is no text: what the scan says
/// of it as of a fetch that failed, as it always has -- a `.meta` is read as
/// text before anything of it is.
pub const NO_TEXT: &str = "it is no UTF-8 text";

/// The reader's list of system calls, compiled in: the trace of its
/// reference work under each allocator it runs with -- the C library's, as
/// tests allocate, and jemalloc, as `atomos` does (decision 0020) --
/// (`tests/confined.rs` makes it again with `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../../data/system-calls");

/// The reader's list: [`SYSTEM_CALLS`] read. A list not made holds why,
/// and the reader's start ends with it (`AllowList::made`).
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::made(SYSTEM_CALLS, [])
}

/// The reader confined by its limits and its list, for good: first thing
/// after it took what it was handed, while it has one thread. A layer
/// that cannot be laid ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &[],
    });
}

/// What the reader's request file holds, taken before it is confined: a
/// file's seals and status are calls off its list. None where it was
/// handed nothing.
///
/// # Errors
///
/// What the kernel answered, or a file without every seal or longer than
/// a request may be ([`request::MOST`]).
pub fn taken(given: Option<&Given>) -> Result<Vec<u8>, io::Error> {
    let file = given
        .and_then(|given| given.further.first())
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    atomos_confinement::sealed::read(file.try_clone()?, request::MOST).map_err(io::Error::other)
}

/// The reader's work: its `request`, as [`taken`] took it, read and
/// answered from the document in `input` -- its descriptor 0 --, in pieces
/// on its `channel`; then it waits until the scan ends it, or closes its
/// channel: why its work ended. Nothing it was handed is dropped: closing
/// a descriptor is a call off its list.
#[must_use]
pub fn work(input: &File, channel: &dyn Serving, request: Result<Vec<u8>, io::Error>) -> io::Error {
    let request = match request.and_then(|bytes| request::read(&bytes).map_err(io::Error::other)) {
        Ok(request) => request,
        Err(error) => return error,
    };
    let answered = answered(input, &request);
    if let Err(error) = sent(channel, &answered) {
        return error;
    }
    match helper::serve::<Unasked>(channel, |_| Ok(())) {
        Ended::Closed => io::Error::from(io::ErrorKind::ConnectionAborted),
        other => io::Error::other(atomos_error::said(&other)),
    }
}

/// `answer` sent on `channel`, in pieces as long as a piece may be, and
/// its end, which says its length.
///
/// # Errors
///
/// Where a piece could not be sent.
pub fn sent(channel: &dyn Serving, answer: &[u8]) -> Result<(), io::Error> {
    for piece in answer.chunks(Piece::LONGEST_BYTES) {
        channel
            .answer(&Piece::Bytes(piece).written(), &[])
            .map_err(io::Error::from)?;
    }
    channel
        .answer(&Piece::End(answer.len() as u64).written(), &[])
        .map_err(io::Error::from)
}

/// The one library the reader digests by made ready, before it is
/// confined: OpenSSL reads its configuration file and sets its locks up at
/// its first use, a file opened that no list of the reader's holds -- so
/// that once confined the reader opens no file at all.
pub fn readied() {
    let _ = atomos_cryptography::digest::content(&[]);
}

/// The reader's life after its entry, as every helper's
/// (`atomos_confinement::helper::main`): what it was handed taken -- its
/// request file, of the kind a sealed memory file is --, its request's
/// bytes read, its digest made ready, confined, its work done and why it
/// ended said.
pub fn main() -> ! {
    helper::main(
        NAME,
        &[Kind::File(Access::ReadWrite)],
        |given| {
            let request = taken(given);
            readied();
            confine();
            request
        },
        |given, request| work(&given.input, &given.channel, request),
    )
}

/// The document of `request` in `file` read as the request says: the
/// answer, written.
#[must_use]
pub fn answered(file: &File, request: &Request) -> Vec<u8> {
    let document = || Window::of(file, request.at, request.length);
    match &request.work {
        Work::Unpacked => bounded(&unpacked(document())),
        Work::Meta => bounded(&meta(document())),
        Work::Tracker { wanted } => {
            bounded(&json(document(), |input| tracker::read(input, wanted)))
        }
        Work::Kev => bounded(&json(document(), |input| kev::read(input))),
        Work::Chromium => bounded(&json(document(), listing)),
        Work::Epss => bounded(&packed(document, |input| epss::read(BufReader::new(input)))),
        Work::Nvd => bounded(&packed(document, |input| nvd::read(input))),
        Work::Osv {
            ecosystem,
            wanted,
            now,
        } => bounded(&archive(document, |input| {
            osv::archive::read(input, ecosystem, wanted, *now)
        })),
    }
}

/// `answer` written, where the scan's reader of answers reads it back --
/// within every bound the scan holds an answer to ([`answer::read`]) --
/// and otherwise a refusal that says why, beside what the document was
/// held to: a feed too large for an answer is refused by its reader, never
/// sent as an answer the scan would take for a broken protocol.
fn bounded<T: Answered>(answer: &Answer<T>) -> Vec<u8> {
    let written = answer::written(answer);
    match answer::read::<T>(&written) {
        Ok(_) => written,
        Err(malformed) => {
            let held = match answer {
                Answer::Read { held, .. } => Some(held.clone()),
                Answer::Refused { held, .. } => held.clone(),
            };
            answer::written(&Answer::<T>::Refused {
                held,
                why: format!(
                    "its answer is none the scan reads: {}",
                    atomos_error::said(&malformed)
                ),
            })
        }
    }
}

/// A document: its bytes in a file from where it begins, and no more of
/// them than it is long, read by `pread(2)` where they lie.
#[derive(Debug)]
pub struct Window<'a> {
    /// The file.
    file: &'a File,
    /// Where the document begins in it.
    start: u64,
    /// How long the document is.
    length: u64,
    /// Where in the document the next read begins.
    at: u64,
}

impl<'a> Window<'a> {
    /// The `length` bytes of `file` from `start` on.
    #[must_use]
    pub fn of(file: &'a File, start: u64, length: u64) -> Self {
        Self {
            file,
            start,
            length,
            at: 0,
        }
    }
}

impl Read for Window<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.length.saturating_sub(self.at);
        let most = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let offset = self
            .start
            .checked_add(self.at)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let read = self.file.read_at(&mut buffer[..most], offset)?;
        self.at += read as u64;
        Ok(read)
    }
}

impl Seek for Window<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let before = || io::Error::new(io::ErrorKind::InvalidInput, "before the document's start");
        self.at = match to {
            SeekFrom::Start(at) => at,
            SeekFrom::End(offset) => self.length.checked_add_signed(offset).ok_or_else(before)?,
            SeekFrom::Current(offset) => self.at.checked_add_signed(offset).ok_or_else(before)?,
        };
        Ok(self.at)
    }
}

/// `packed`, gzip, unpacked as it is read by the one bounded decoder: to
/// [`UNPACKED`] at most, and refused past it, never read cut short.
fn unpacking<'a>(packed: impl Read + 'a) -> Decoder<'a> {
    let bounds = Bounds {
        expanded_bytes: UNPACKED,
        memory_bytes: PRESET_MEMORY,
    };
    Decoder::new(Gzip::default(), packed, bounds)
}

/// What a digest finished says of the document it was taken of.
fn held(read: Result<(String, u64), io::Error>) -> Option<Held> {
    read.ok().map(|(sha256, size)| Held { sha256, size })
}

/// A document kept as it came that could not be read to its end within
/// the bytes a feed may be ([`ARRIVING`]): refused, held to nothing.
fn unread<T>() -> Answer<T> {
    Answer::Refused {
        held: None,
        why: format!("it could not be read to its end within the {ARRIVING} bytes a feed may be"),
    }
}

/// A gzip file unpacked: the digest and size of what it unpacks to.
fn unpacked(document: Window<'_>) -> Answer<()> {
    match held(Hashing::new(unpacking(document), UNPACKED).finished()) {
        Some(held) => Answer::Read { held, value: () },
        None => Answer::Refused {
            held: None,
            why: "its gzip does not unpack, or unpacks to more than a feed may be".to_owned(),
        },
    }
}

/// NVD's `.meta`, held to its bytes as they came: refused where it is no
/// UTF-8 text, or says no field a `.meta` must.
fn meta(document: Window<'_>) -> Answer<nvd::meta::Meta> {
    let mut hashing = Hashing::new(document, ARRIVING);
    let mut bytes = Vec::new();
    let read = hashing
        .read_to_end(&mut bytes)
        .and_then(|_| hashing.finished());
    let Some(held) = held(read) else {
        return unread();
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Answer::Refused {
            held: Some(held),
            why: NO_TEXT.to_owned(),
        };
    };
    concluded(Some(held), nvd::meta::read(&text))
}

/// A JSON feed, kept gzip-packed, parsed by `parse` as it unpacks and held
/// to the digest of its text: refused by what `parse` said, beside that
/// digest; none where it does not unpack to its end.
fn json<T: Answered, E: std::error::Error>(
    document: Window<'_>,
    parse: impl FnOnce(&mut dyn BufRead) -> Result<T, E>,
) -> Answer<T> {
    let mut text = Hashing::new(unpacking(document), UNPACKED);
    let parsed = parse(&mut BufReader::new(&mut text));
    concluded(held(text.finished()), parsed)
}

/// A gzip file kept as it came, held to the digest of its bytes and parsed
/// by `parse` as it unpacks: where `parse` refuses it, what it said -- or
/// that it does not unpack, where it does not.
fn packed<'a, T: Answered, E: std::error::Error>(
    document: impl Fn() -> Window<'a>,
    parse: impl FnOnce(&mut dyn Read) -> Result<T, E>,
) -> Answer<T> {
    let mut bytes = Hashing::new(document(), ARRIVING);
    let parsed = parse(&mut unpacking(BufReader::new(&mut bytes)));
    let held = held(bytes.finished());
    match parsed {
        Err(_) if !unpacks(document()) => Answer::Refused {
            held,
            why: "it does not unpack".to_owned(),
        },
        parsed => concluded(held, parsed),
    }
}

/// Whether a gzip file unpacks, to its end and within its bound.
fn unpacks(document: Window<'_>) -> bool {
    Hashing::new(unpacking(document), UNPACKED)
        .finished()
        .is_ok()
}

/// OSV's archive, as it came: held to the digest of its bytes first, then
/// read again from its start by `parse`.
fn archive<'a, T: Answered, E: std::error::Error>(
    document: impl Fn() -> Window<'a>,
    parse: impl FnOnce(&mut BufReader<Window<'a>>) -> Result<T, E>,
) -> Answer<T> {
    let Some(held) = held(Hashing::new(BufReader::new(document()), ARRIVING).finished()) else {
        return unread();
    };
    concluded(Some(held), parse(&mut BufReader::new(document())))
}

/// What a read came to: what `parsed` holds, or why it was refused, beside
/// what the document was `held` to -- refused where it could not be read
/// to its end.
fn concluded<T, E: std::error::Error>(held: Option<Held>, parsed: Result<T, E>) -> Answer<T> {
    match (held, parsed) {
        (Some(held), Ok(value)) => Answer::Read { held, value },
        (held, Err(error)) => Answer::Refused {
            held,
            why: atomos_error::said(&error),
        },
        (None, Ok(_)) => Answer::Refused {
            held: None,
            why: "it does not unpack to its end".to_owned(),
        },
    }
}

atomos_error::error! {
    /// Why Google's listing of releases does not read: reading it, or the
    /// listing's one reader.
    #[derive(Debug)]
    enum Listing {
        /// Reading it.
        #[error(transparent)]
        Read(#[from] io::Error),
        /// Its reader.
        #[error(transparent)]
        Unread(#[from] chromiumdash::Unread),
    }
}

/// Google's releases of Chromium's Stable channel for Linux, read by the
/// listing's one reader.
fn listing(input: &mut dyn BufRead) -> Result<Vec<chromiumdash::Published>, Listing> {
    // Through the one bounded read, so that a listing past its bound is
    // refused as one, never read cut short.
    let bound = u64::try_from(chromiumdash::MAX_LISTING).unwrap_or(u64::MAX);
    let bytes = bounded::read(input, bound).map_err(io::Error::from)?;
    Ok(chromiumdash::read(&bytes, chromiumdash::STABLE_LINUX)?)
}

#[cfg(test)]
mod tests {
    //! The reader's work in the test's own process, unconfined: every work
    //! on a document of its feed and on one that is none, where a store
    //! keeps it -- between other bytes of its file. Technique: partition
    //! by work and by document (its feed's, none), and the window's edges.
    //! Oracle: the feeds' fixtures, the digest of the document's bytes (or
    //! of what it unpacks to), and the refusals' words. (The reader
    //! confined, and its layers, are `tests/confined.rs`'s; a confined
    //! reader writes no file, so none of its measures of coverage either.)

    use std::collections::BTreeSet;
    use std::fs::File;
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    use std::path::Path;
    use std::time::SystemTime;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    use atomos_confinement::channel::{Channel, FRAMED};
    use atomos_testkit::published::Published;

    use super::{NO_TEXT, Window, answered, bounded, concluded, taken, work};
    use crate::confined::Piece;
    use crate::confined::answer::{self, Answer, Answered, Held};
    use crate::confined::request::{self, Request, Work};
    use crate::feeds::nvd::Scored;
    use crate::feeds::osv::archive::Ecosystem;
    use crate::feeds::{epss, kev, nvd, tracker};

    /// What the store keeps before a document, and after it.
    const BEFORE: &[u8] = b"the header the store keeps";
    const AFTER: &[u8] = b"another document's bytes";

    /// The fixture `name` of the feeds.
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("data/feeds")
                .join(name),
        )
        .expect("a fixture")
    }

    /// `bytes`, gzip-compressed.
    fn gzipped(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("written");
        encoder.finish().expect("finished")
    }

    /// What `bytes` are held to.
    fn held_to(bytes: &[u8]) -> Held {
        Held {
            sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)),
            size: bytes.len() as u64,
        }
    }

    /// `bytes` between [`BEFORE`] and [`AFTER`] in a file of their own.
    fn kept(bytes: &[u8]) -> File {
        let mut file = tempfile::tempfile().expect("a file");
        file.write_all(&[BEFORE, bytes, AFTER].concat())
            .expect("written");
        file
    }

    /// `bytes` read as `work` says, where a store keeps them: the answer.
    fn answer<T: Answered>(work: Work, bytes: &[u8]) -> Answer<T> {
        let request = Request {
            at: BEFORE.len() as u64,
            length: bytes.len() as u64,
            work,
        };
        answer::read::<T>(&answered(&kept(bytes), &request)).expect("an answer the scan reads")
    }

    /// The value `answer` read, held to `held`.
    fn read<T: std::fmt::Debug>(answer: Answer<T>, held: &Held) -> T {
        match answer {
            Answer::Read { held: was, value } => {
                assert_eq!(&was, held);
                value
            }
            refused @ Answer::Refused { .. } => panic!("refused: {refused:?}"),
        }
    }

    /// Why `answer` was refused, held to `held`.
    fn refused<T: std::fmt::Debug>(answer: Answer<T>, held: Option<&Held>) -> String {
        match answer {
            Answer::Refused { held: was, why } => {
                assert_eq!(was.as_ref(), held);
                why
            }
            read @ Answer::Read { .. } => panic!("read: {read:?}"),
        }
    }

    /// Debian's source packages the tracker's fixture names.
    fn packages() -> BTreeSet<String> {
        ["openssh", "openssl", "zlib"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn a_gzip_file_is_answered_by_the_digest_of_what_it_unpacks_to_and_no_gzip_is_refused() {
        let text = fixture("kev.json");
        read(
            answer::<()>(Work::Unpacked, &gzipped(&text)),
            &held_to(&text),
        );
        let why = refused(answer::<()>(Work::Unpacked, b"not gzip"), None);
        assert_eq!(
            why,
            "its gzip does not unpack, or unpacks to more than a feed may be"
        );
    }

    #[test]
    fn nvd_s_meta_is_read_as_it_came_and_one_of_no_text_or_no_field_refused() {
        let meta = fixture("nvdcve-2.0-2026.meta");
        let value = read(
            answer::<nvd::meta::Meta>(Work::Meta, &meta),
            &held_to(&meta),
        );
        assert_eq!(value.sha256.len(), 64);
        let no_text = b"\xff\xfe";
        let why = refused(
            answer::<nvd::meta::Meta>(Work::Meta, no_text),
            Some(&held_to(no_text)),
        );
        assert_eq!(why, NO_TEXT);
        let no_field = b"lastModifiedDate:2026-12-20T18:00:07-05:00\r\n";
        refused(
            answer::<nvd::meta::Meta>(Work::Meta, no_field),
            Some(&held_to(no_field)),
        );
    }

    #[test]
    fn the_json_feeds_are_read_as_they_unpack_and_held_to_their_text() {
        let text = fixture("tracker.json");
        let tracker = read(
            answer::<tracker::Tracker>(Work::Tracker { wanted: packages() }, &gzipped(&text)),
            &held_to(&text),
        );
        assert!(
            tracker
                .packages
                .keys()
                .all(|name| packages().contains(name))
        );
        assert!(!tracker.packages.is_empty());
        let text = fixture("kev.json");
        let catalogue = read(
            answer::<kev::Catalogue>(Work::Kev, &gzipped(&text)),
            &held_to(&text),
        );
        assert!(!catalogue.entries.is_empty());
        let text = fixture("chromium-releases.json");
        let releases = read(
            answer::<Vec<atomos_intake::chromiumdash::Published>>(Work::Chromium, &gzipped(&text)),
            &held_to(&text),
        );
        assert_ne!(releases, Vec::new());
        // A catalogue of no field, refused beside the digest of its text;
        // bytes that are no gzip, beside none.
        refused(
            answer::<kev::Catalogue>(Work::Kev, &gzipped(b"{}")),
            Some(&held_to(b"{}")),
        );
        refused(answer::<kev::Catalogue>(Work::Kev, b"not gzip"), None);
        let listing = b"no listing";
        refused(
            answer::<Vec<atomos_intake::chromiumdash::Published>>(
                Work::Chromium,
                &gzipped(listing),
            ),
            Some(&held_to(listing)),
        );
    }

    #[test]
    fn the_gzip_feeds_kept_as_they_came_are_held_to_their_bytes() {
        let scores = fixture("epss.csv.gz");
        let value = read(
            answer::<epss::Scores>(Work::Epss, &scores),
            &held_to(&scores),
        );
        assert!(!value.scores.is_empty());
        let feed = fixture("nvdcve-2.0-2026.json.gz");
        let value = read(answer::<Vec<Scored>>(Work::Nvd, &feed), &held_to(&feed));
        assert_ne!(value, Vec::new());
        // No gzip: it does not unpack; a gzip of no feed: what its reader
        // said, beside the digest of its bytes.
        let why = refused(
            answer::<epss::Scores>(Work::Epss, b"not gzip"),
            Some(&held_to(b"not gzip")),
        );
        assert_eq!(why, "it does not unpack");
        let none = gzipped(b"no scores");
        let why = refused(
            answer::<Vec<Scored>>(Work::Nvd, &none),
            Some(&held_to(&none)),
        );
        assert_ne!(why, "it does not unpack");
    }

    #[test]
    fn osv_s_archive_is_read_as_it_came_and_no_archive_refused_beside_its_digest() {
        let archive = Published::feeds(&Path::new(env!("CARGO_MANIFEST_DIR")).join("data/feeds"))
            .document("/osv/Debian/all.zip")
            .expect("an archive")
            .body;
        let work = || Work::Osv {
            ecosystem: "Debian:13".to_owned(),
            wanted: packages(),
            now: SystemTime::now(),
        };
        let value = read(answer::<Ecosystem>(work(), &archive), &held_to(&archive));
        assert_ne!(value.records, Vec::new());
        refused(
            answer::<Ecosystem>(work(), b"no archive"),
            Some(&held_to(b"no archive")),
        );
    }

    #[test]
    fn an_answer_the_scan_would_not_read_is_sent_as_a_refusal_beside_what_was_held() {
        // A score past a hundred: a value the scan's reader refuses.
        let past = Answer::Read {
            held: held_to(b"feed"),
            value: vec![Scored {
                id: "CVE-2026-9".to_owned(),
                assessments: vec![nvd::Assessment {
                    version: String::new(),
                    vector: String::new(),
                    score: 101,
                    source: String::new(),
                    primary: true,
                }],
            }],
        };
        let why = refused(
            answer::read::<Vec<Scored>>(&bounded(&past)).expect("a refusal the scan reads"),
            Some(&held_to(b"feed")),
        );
        assert!(
            why.starts_with("its answer is none the scan reads: item 2 "),
            "{why}"
        );
        // What it reads is sent as it is.
        let within = Answer::<()>::Refused {
            held: None,
            why: "why".to_owned(),
        };
        assert_eq!(bounded(&within), answer::written(&within));
    }

    #[test]
    fn a_window_reads_its_document_alone_and_seeks_within_it() {
        let file = kept(b"document");
        let mut window = Window::of(&file, BEFORE.len() as u64, 8);
        let mut whole = Vec::new();
        window.read_to_end(&mut whole).expect("read");
        assert_eq!(whole, b"document");
        assert_eq!(window.seek(SeekFrom::End(-3)).expect("sought"), 5);
        let mut rest = String::new();
        window.read_to_string(&mut rest).expect("read");
        assert_eq!(rest, "ent");
        assert_eq!(window.seek(SeekFrom::Current(-8)).expect("sought"), 0);
        assert_eq!(window.seek(SeekFrom::Start(2)).expect("sought"), 2);
        for before in [SeekFrom::End(-9), SeekFrom::Current(-3)] {
            assert_eq!(
                window.seek(before).map_err(|error| error.kind()),
                Err(std::io::ErrorKind::InvalidInput)
            );
        }
        // A window past the file's end reads what the file holds, and a
        // start past every offset is refused, never wrapped.
        let mut past = Window::of(&file, BEFORE.len() as u64, u64::MAX);
        let mut all = Vec::new();
        past.read_to_end(&mut all).expect("read");
        assert_eq!(all, [&b"document"[..], AFTER].concat());
        let mut wrapped = Window::of(&file, u64::MAX, 8);
        wrapped.seek(SeekFrom::Start(1)).expect("sought");
        assert_eq!(
            wrapped.read(&mut [0; 4]).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
    }

    #[test]
    fn a_refusal_the_scan_would_not_read_is_sent_in_a_few_words_beside_what_was_held() {
        // A refusal longer than an item may be: refused again, by what
        // the scan's reader says of it, beside the same digest.
        let long = Answer::<()>::Refused {
            held: Some(held_to(b"feed")),
            why: "x".repeat(answer::ITEM),
        };
        let why = refused(
            answer::read::<()>(&bounded(&long)).expect("a refusal the scan reads"),
            Some(&held_to(b"feed")),
        );
        assert!(
            why.starts_with("its answer is none the scan reads: "),
            "{why}"
        );
    }

    #[test]
    fn a_document_that_cannot_be_read_to_its_end_is_refused_held_to_nothing() {
        // Where the document is said to begin past every offset, the file
        // reads nothing of it: NVD's `.meta` and OSV's archive, both held
        // to their bytes as they came.
        let file = kept(b"document");
        let unreadable = |work| Request {
            at: u64::MAX,
            length: 8,
            work,
        };
        let why = "it could not be read to its end within the 536870912 bytes a feed may be";
        let meta = answer::read::<nvd::meta::Meta>(&answered(&file, &unreadable(Work::Meta)))
            .expect("an answer the scan reads");
        assert_eq!(refused(meta, None), why);
        let records = answer::read::<Ecosystem>(&answered(
            &file,
            &unreadable(Work::Osv {
                ecosystem: "Debian:13".to_owned(),
                wanted: packages(),
                now: SystemTime::UNIX_EPOCH,
            }),
        ))
        .expect("an answer the scan reads");
        assert_eq!(refused(records, None), why);
        // A parse that ended well before its document did not unpack to
        // its end: refused, held to nothing.
        assert_eq!(
            refused(concluded::<(), std::io::Error>(None, Ok(())), None),
            "it does not unpack to its end"
        );
    }

    #[test]
    fn a_request_that_does_not_read_ends_the_work_by_why_and_nothing_is_answered() {
        let (scan, reader) = Channel::pair(FRAMED).expect("a channel");
        let file = kept(b"document");
        let untaken = work(
            &file,
            &reader,
            Err(std::io::Error::other("no request file")),
        );
        assert_eq!(untaken.to_string(), "no request file");
        let unread = work(&file, &reader, Ok(b"no request".to_vec()));
        assert_eq!(
            unread.to_string(),
            request::read(b"no request")
                .expect_err("no request")
                .to_string()
        );
        drop(reader);
        assert!(
            matches!(scan.receive(), Ok(None)),
            "nothing was sent before the channel closed"
        );
        // A channel the scan closed: the answer is not sent, and that it
        // was not ends the work.
        let (scan, reader) = Channel::pair(FRAMED).expect("a channel");
        drop(scan);
        let asked = Request {
            at: BEFORE.len() as u64,
            length: 8,
            work: Work::Unpacked,
        };
        let unsent = work(&file, &reader, Ok(request::written(&asked)));
        assert_eq!(unsent.kind(), std::io::ErrorKind::BrokenPipe, "{unsent}");
    }

    #[test]
    fn a_message_of_the_scan_s_once_the_answer_is_sent_ends_the_work_by_it() {
        let (scan, reader) = Channel::pair(FRAMED).expect("a channel");
        let text = fixture("kev.json");
        let packed = gzipped(&text);
        let file = kept(&packed);
        let asked = Request {
            at: BEFORE.len() as u64,
            length: packed.len() as u64,
            work: Work::Unpacked,
        };
        // The reader is asked nothing on its channel: a message there,
        // waiting before it answers, ends its work once it answered.
        scan.send(b"the scan asks nothing", &[]).expect("sent");
        let ended = work(&file, &reader, Ok(request::written(&asked)));
        assert!(
            ended.to_string().starts_with("a request was refused"),
            "{ended}"
        );
        let expected = answered(&file, &asked);
        let pieces = [
            Piece::Bytes(&expected).written(),
            Piece::End(expected.len() as u64).written(),
        ];
        for piece in pieces {
            let record = scan.receive().expect("received").expect("a piece");
            assert_eq!(record.bytes, piece);
        }
    }

    #[test]
    fn a_reader_handed_no_request_file_takes_none() {
        assert_eq!(
            taken(None).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
    }
}
